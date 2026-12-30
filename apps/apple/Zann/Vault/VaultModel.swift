import Foundation
import ZannCoreKit

/// How many items one `itemsList` call pages in, as COSMIC's `PAGE_LIMIT`.
let itemsPageLimit: UInt32 = 200
/// Scrolling keeps at most this many items loaded, as COSMIC's
/// `ITEM_CACHE_LIMIT`; a search still reaches the whole vault past it.
private let itemCacheLimit = Int(itemsPageLimit) * 5
/// A row this close to the end of the list loads the next page.
private let prefetchRows = 40
/// A category or folder showing fewer rows loads the next page by itself.
private let minVisibleRows = 24
/// The pause after a keystroke before the core searches, as COSMIC's.
private let searchDebounceNanoseconds: UInt64 = 180_000_000

/// The `CoreError.Sync` kind for a server that no longer proves the identity
/// this device pinned.
private let serverIdentityChanged = "server_identity_changed"

/// One unlocked vault: the loaded pages, the sidebar categories, the visible
/// list and the selected item's projected fields. The core searches and
/// pages; categories, filtering and field projection come from zann-ui-core;
/// this type only holds selection and sequences the blocking calls. Dropping
/// it on lock drops every secret it held.
@MainActor
final class VaultModel: ObservableObject {
    typealias Detail = ItemDetailViewFfi

    /// The server that syncs this vault proves a different identity than the
    /// one this device pinned. Retrying cannot help; the way out is to forget
    /// it and connect again, and the confirmation says how many local changes
    /// wait for that.
    struct StaleServer: Equatable {
        let storageID: String
        let name: String
        let pendingChanges: UInt64
    }

    /// The vault on screen is a server's, but no connection syncs it any
    /// more: its server was forgotten, or its sign-in never reached this
    /// Mac's config. Its unsent changes wait until the user connects to
    /// `serverURL` again with the same account, which takes the vault over.
    struct Disconnected: Equatable {
        let storageID: String
        let serverURL: String?
        let pendingChanges: UInt64
    }

    /// The open vault's first page for `query` with the storage's vaults,
    /// loaded together so the picker and the list never disagree.
    struct Contents {
        let page: ItemPage
        let filter: VaultListFilter
        let vaults: [VaultSummaryFfi]
        let vault: VaultSummaryFfi?
        let storages: [StorageSummaryFfi]
        let storage: StorageSummaryFfi?
        let syncState: StorageSyncStateFfi?
        let serverConnected: Bool
    }

    /// The vaults of the storage on screen; the picker shows when there are
    /// several.
    @Published private(set) var vaults: [VaultSummaryFfi] = []
    /// The vault whose items are listed.
    @Published private(set) var vaultID: String?
    @Published private(set) var storageID: String?
    @Published private(set) var storages: [StorageSummaryFfi] = []
    @Published private(set) var contextReady = true
    /// A vault switch is loading.
    @Published private(set) var switching = false
    @Published private(set) var categories: [CategoryViewFfi] = []
    @Published private(set) var folders = FolderTreeFfi(itemsWithoutFolder: 0, tree: [])
    @Published private(set) var visibleItems: [ItemSummary] = []
    @Published private(set) var totalCount: UInt64 = 0
    @Published private(set) var detail: Detail?
    @Published private(set) var detailLoading = false

    var selectedRow: ItemSummary? { visibleItems.first { $0.id == selectedItemID } }
    var canEdit: Bool {
        selectedRow?.deleted == false && detail?.id == selectedItemID && history == nil &&
        !switching && contextReady && !changingTrash && trashPrompt == nil
    }

    @Published var trashPrompt: TrashPrompt?
    @Published private(set) var changingTrash = false
    var canChangeTrash: Bool {
        contextReady && !switching && !syncing && !changingTrash && !selectingAll && editor == nil && history == nil && trashPrompt == nil
    }
    @Published private(set) var error: String?

    @Published var categoryID: String {
        didSet { if categoryID != oldValue { filterChanged() } }
    }

    /// Narrows the list to a folder and everything below it; the sidebar
    /// pairs it with the "all" category.
    @Published var folder = FolderFilterFfi.any {
        didSet { if folder != oldValue { filterChanged() } }
    }

    @Published var query = "" {
        didSet { if query != oldValue { queryChanged() } }
    }

    @Published var updatedRange: DateInterval? {
        didSet { if updatedRange != oldValue { queryChanged() } }
    }

    func clearListFilters() {
        updatedRange = nil
        query = ""
    }

    /// The core is searching for a query typed after the list loaded.
    @Published private(set) var searching = false
    /// The next page is loading.
    @Published private(set) var loadingMore = false

    @Published private(set) var itemSelection = ItemSelection()
    @Published private(set) var selectingAll = false
    var selectedItemID: String? { itemSelection.singleID }
    /// The open create or edit form; at most one at a time.
    @Published private(set) var history: ItemHistoryModel?
    @Published private(set) var editor: ItemEditorModel?
    /// Whether a server holds this vault's storage, so syncing means something.
    @Published private(set) var canSync: Bool
    /// The selected server has not committed its first cache checkpoint yet.
    var awaitingFirstSync: Bool {
        guard canSync else { return false }
        if storageID == nil { return true }
        return !vaults.isEmpty && syncState?.link == .connected &&
            syncState?.lastSyncedAt == nil && (running == nil || syncing)
    }
    @Published private(set) var syncingStorageID: String?
    /// Progress belongs to its server, even after navigation moves elsewhere.
    var syncing: Bool { running != nil && syncingStorageID == storageID }
    /// Why the last sync failed; the vault stays usable offline.
    @Published private(set) var syncError: String?
    /// Set while the last sync was refused for a changed server identity.
    @Published private(set) var staleServer: StaleServer?
    /// Set while the last sync found the vault's server connection gone.
    @Published private(set) var disconnected: Disconnected?
    /// What the sync indicator knows about the open storage.
    @Published private(set) var syncState: StorageSyncStateFfi?

    /// The sidebar's sync indicator, as zann-ui-core decides it.
    var indicator: SyncIndicatorFfi? {
        guard syncState != nil || canSync else { return nil }
        return syncIndicator(
            input: SyncStatusInputFfi(
                link: syncState?.link ?? .connected,
                serverUrl: syncState?.serverUrl,
                pendingChanges: syncState?.pendingChanges ?? 0,
                syncing: syncing,
                failed: syncError != nil
            )
        )
    }

    private let detailLoader: ItemDetailLoader
    private let core: CoreFacade
    private var strings: Strings
    /// The core decides when to sync and admits one sync at a time, manual
    /// or automatic; this type only runs the timer and the sync.
    private let schedule = AutoSyncScheduleFfi()
    private var autoSync: Task<Void, Never>?
    /// The sync the schedule admitted, until it ends.
    @Published private var running: Task<Void, Never>?
    private var syncRunID: UUID?
    private var syncRelay: SyncCommitRelay?
    /// Invalidates UI reads across vault/storage switches, including A → B → A.
    private var contextGeneration = 0
    /// A completed pull may need a fresh page after a local switch finishes.
    private struct SyncRefresh { let storageID: String? }
    private var syncRefreshContext: SyncRefresh?
    private var refreshingSync = false
    /// The loaded pages of the list for `appliedFilter`.
    private var items: [ItemSummary] = []
    private var nextCursor: String?
    /// The trimmed query whose results `items` holds. While a newer one waits
    /// for the core, the loaded items narrow locally.
    private var appliedFilter = VaultListFilter.all
    /// Bumped whenever `items` is replaced, so a page loaded for an older list
    /// is dropped.
    private var listGeneration = 0
    private var search: Task<Void, Never>?
    private var counts: ItemCountsFfi
    /// Shared vaults show the infrastructure categories.
    private var scope: VaultScopeFfi?
    /// Bumped on every selection so a slow load cannot show a previous item.
    private var selection = 0
    var detailSelectionGeneration: Int { selection }
    /// Cached replicas open immediately; the core selects a first synced catalog.
    init(
        core: CoreFacade, contents: Contents, strings: Strings
    ) {
        detailLoader = ItemDetailLoader(core: core)
        self.core = core
        self.strings = strings
        counts = contents.page.counts
        vaultID = contents.vault?.id
        storageID = contents.storage?.id
        scope = contents.vault?.scope
        categoryID = "all"
        canSync = contents.syncState != nil || contents.serverConnected
        schedule.unlocked(synced: false)
        apply(contents)
        Task { await refreshSyncState() }
    }

    /// Reads the open storage's sync state again; a failed read keeps the
    /// last one rather than hiding the indicator.
    func refreshSyncState() async {
        let core = core
        guard let wanted = storageID else { return }
        let generation = contextGeneration
        let result = await BlockingCore.run {
            Result { try core.storageSyncState(storageId: wanted) }
        }
        guard wanted == storageID, generation == contextGeneration, !switching else { return }
        if case .success(let state) = result { applySyncState(state, storageID: wanted) }
    }

    /// Syncs whenever the core's schedule says so until `stopAutoSync`. A tick
    /// that finds nothing due costs one call into the core.
    func startAutoSync() {
        guard autoSync == nil else { return }
        autoSync = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if !self.switching, !self.changingTrash, self.trashPrompt == nil, self.contextReady, let ticket = self.schedule.takeDue() {
                    await self.start(ticket).value
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    /// Suspension stops the shell's timer without invalidating an admitted
    /// core sync or the still-unlocked scheduler.
    func pauseAutoSync() {
        autoSync?.cancel()
        autoSync = nil
    }

    func resumeAutoSync() {
        schedule.foregrounded()
        startAutoSync()
    }

    /// The vault is locking: nothing more is due, and a sync still running
    /// (which the core's lock cancels) schedules nothing.
    func stopAutoSync() {
        selectingAll = false
        trashPrompt = nil
        discardHistory()
        contextGeneration += 1
        syncRunID = nil
        syncRelay?.cancel()
        detailLoader.cancel()
        detailLoading = false
        autoSync?.cancel()
        autoSync = nil
        schedule.locked()
    }

    /// Syncs now, or waits for the sync already running.
    func sync() async {
        guard !changingTrash, trashPrompt == nil, !switching, contextReady else { return }
        let wanted = storageID
        if let running, syncingStorageID != wanted {
            await running.value
            guard wanted == storageID, !switching, contextReady else { return }
        }
        if let ticket = schedule.takeNow() {
            start(ticket)
        }
        await running?.value
    }

    @discardableResult
    private func start(_ ticket: AutoSyncTicketFfi) -> Task<Void, Never> {
        let storage = storageID
        syncingStorageID = storage
        let task = Task { await self.run(ticket, storage: storage) }
        running = task
        return task
    }

    private enum Synced {
        case noServer
        case completed(changed: Bool)
        case identityChanged(StaleServer)
        case disconnected(Disconnected)
    }

    /// Pushes local changes and pulls the server's, then reloads the list on
    /// screen if anything changed; the core picks the server and the vault to
    /// show. A Mac that never signed in to a server has nothing to sync.
    private func run(_ ticket: AutoSyncTicketFfi, storage wantedStorage: String?) async {
        let runID = UUID()
        syncRunID = runID
        let bootstrapGeneration = contextGeneration
        let relay = SyncCommitRelay { [weak self] update in
            guard let self, self.syncRunID == runID else { return }
            if self.syncingStorageID == nil { self.syncingStorageID = update.storageId }
            guard self.storageID == update.storageId ||
                (self.storageID == nil && self.contextGeneration == bootstrapGeneration) else { return }
            self.syncRefreshContext = SyncRefresh(storageID: self.storageID)
            await self.refreshSyncedContents(reloadDetail: false)
        }
        syncRelay = relay
        defer {
            relay.cancel()
            syncRelay = nil
            syncRunID = nil
            running = nil
            syncingStorageID = nil
            schedule.finished(ticket: ticket)
        }
        let core = core
        let result = await BlockingCore.run {
            Result { () -> Synced in
                if let wantedStorage {
                    let state = try core.storageSyncState(storageId: wantedStorage)
                    if state.link == .disconnected {
                        return .disconnected(Disconnected(storageID: wantedStorage, serverURL: state.serverUrl, pendingChanges: state.pendingChanges))
                    }
                } else if try !core.appStatus().serverConnected { return .noServer }
                let outcome: SyncOutcomeFfi
                do {
                    outcome = try core.remoteSync(storageId: wantedStorage, progress: relay)
                } catch let failure as CoreError {
                    guard case .Sync(serverIdentityChanged, _) = failure,
                          let wantedStorage, let stale = try Self.staleServer(core, storageID: wantedStorage)
                    else { throw failure }
                    return .identityChanged(stale)
                }
                return .completed(changed: outcome.changesCommitted > 0)
            }
        }
        await relay.finish()
        guard syncRunID == runID, syncingStorageID == storageID else { return }
        switch result {
        case .success(.completed(let changed)):
            succeeded()
            if changed || wantedStorage == nil || vaultID == nil {
                syncRefreshContext = SyncRefresh(storageID: storageID)
                await refreshSyncedContents()
            }
        case .success(.noServer):
            canSync = false
            staleServer = nil
            disconnected = nil
        case .success(.identityChanged(let stale)):
            canSync = true
            syncError = strings("errors.\(serverIdentityChanged)")
            staleServer = stale
            disconnected = nil
        case .success(.disconnected(let gone)):
            canSync = true
            syncError = gone.pendingChanges == 0
                ? strings("errors.server_disconnected")
                : strings(
                    "errors.server_disconnected_pending", ["count": String(gone.pendingChanges)]
                )
            staleServer = nil
            disconnected = gone
        case .failure(let failure):
            canSync = true
            syncError = strings.message(for: failure)
            staleServer = nil
            disconnected = nil
        }
        await refreshSyncState()
    }

    /// Reload the context on screen, never the vault a sync started from.
    /// If navigation supersedes this read, its completion drains the refresh.
    private func refreshSyncedContents(reloadDetail: Bool = true) async {
        guard !refreshingSync, !switching else { return }
        refreshingSync = true
        defer { refreshingSync = false }
        while let refresh = syncRefreshContext {
            guard !switching else { return }
            guard refresh.storageID == storageID, contextReady else {
                syncRefreshContext = nil
                return
            }
            // Consume before awaiting so a newer committed notice stays queued.
            syncRefreshContext = nil
            let generation = contextGeneration
            let revision = listGeneration
            let core = core
            let shown = wantedFilter
            let request = listRequest(shown)
            let loaded = items.count
            let result = await BlockingCore.run {
                Result { try VaultContextLoader.load(core, request: request, keeping: loaded) }
            }
            guard generation == contextGeneration else { continue }
            guard !switching else { return }
            switch result {
            case .success(let contents):
                if revision == listGeneration, shown == wantedFilter {
                    apply(contents)
                    if reloadDetail, let selectedItemID { loadDetail(selectedItemID) }
                    await history?.refresh()
                } else {
                    // Keep the first catalog usable, then read for the latest
                    // list revision instead of losing the committed update.
                    applyContext(contents)
                    categories = scope.map { categoryViews(counts: counts, scope: $0) } ?? []
                    syncRefreshContext = SyncRefresh(storageID: storageID)
                }
            case .failure(let failure): syncError = strings.message(for: failure)
            }
        }
    }

    private func succeeded() {
        canSync = true
        syncError = nil
        staleServer = nil
        disconnected = nil
    }

    /// The vault on screen and what forgetting its server leaves behind, or
    /// `nil` when no connection syncs it: then nothing here can be forgotten
    /// and the refusal stays a plain error. Selection is explicit, so this
    /// always describes the storage currently on screen.
    private nonisolated static func staleServer(_ core: CoreFacade, storageID: String) throws -> StaleServer? {
        guard try core.storageSyncState(storageId: storageID).link == .connected else { return nil }
        guard let storage = try core.listStorages().first(where: { $0.id == storageID }) else {
            throw CoreError.InvalidArgument("the vault on screen is not a known storage")
        }
        return StaleServer(
            storageID: storageID,
            name: storage.name,
            pendingChanges: try core.pendingChangeCount(storageId: storageID)
        )
    }

    /// The first page of the current vault and the storage's vaults.
    nonisolated static func load(_ core: CoreFacade) throws -> Contents {
        try VaultContextLoader.load(core, request: .all, keeping: 0)
    }

    /// Opens another vault of this storage with nothing filtered or
    /// selected. If its items cannot load, the core goes back to the vault
    /// on screen, so the picker and the list keep agreeing.
    func selectVault(_ id: String) async {
        guard !changingTrash, trashPrompt == nil, id != vaultID, editor == nil, history?.restoring != true, !switching, contextReady else { return }
        contextGeneration += 1
        switching = true
        listGeneration += 1
        loadingMore = false
        search?.cancel()
        search = nil
        searching = false
        select(nil)
        defer {
            switching = false
            if contextReady { queryChanged() }
            Task { await refreshSyncedContents() }
        }
        let core = core
        let result = await BlockingCore.run {
            Result { () -> Contents in
                let previous = core.currentVaultId()
                _ = try core.setCurrentVault(id: id)
                do {
                    return try Self.load(core)
                } catch {
                    if let previous { _ = try core.setCurrentVault(id: previous) }
                    throw error
                }
            }
        }
        switch result {
        case .success(let contents):
            error = nil
            select(nil)
            clearListFilters()
            folder = .any
            categoryID = "all"
            apply(contents)
        case .failure(let failure):
            error = describe(failure)
        }
    }

    /// Switches only registered storage contexts. A refused switch keeps the
    /// current list; a committed context whose reads fail never shows old data.
    func selectStorage(_ id: String) async {
        guard !changingTrash, trashPrompt == nil, id != storageID, editor == nil, history?.restoring != true, !switching else { return }
        guard let target = storages.first(where: { $0.id == id }) else { return }
        contextGeneration += 1
        switching = true
        listGeneration += 1
        loadingMore = false
        search?.cancel()
        search = nil
        searching = false
        select(nil)
        defer {
            switching = false
            if contextReady { queryChanged() }
            Task { await refreshSyncedContents() }
        }
        let core = core
        let outcome = await BlockingCore.run {
            VaultContextLoader.select(core, storage: target)
        }
        switch outcome {
        case .refused(let failure):
            error = strings.message(for: failure)
        case .loaded(let contents):
            clearListFilters()
            folder = .any
            categoryID = "all"
            syncError = nil
            staleServer = nil
            disconnected = nil
            apply(contents)
            error = nil
        case .unreadable(let failure):
            clearListFilters()
            folder = .any
            categoryID = "all"
            canSync = false
            staleServer = nil
            disconnected = nil
            nextCursor = nil
            loadingMore = false
            totalCount = 0
            appliedFilter = .all
            storageID = target.id
            vaultID = nil
            vaults = []
            items = []
            visibleItems = []
            categories = []
            folders = FolderTreeFfi(itemsWithoutFolder: 0, tree: [])
            syncState = nil
            syncError = nil
            contextReady = false
            error = strings.message(for: failure)
        }
    }

    func select(_ id: String?) {
        selectItems(id.map { [$0] } ?? [])
    }

    func selectItems(_ ids: Set<String>, toggling: Bool = false) {
        guard history?.restoring != true, ids.isEmpty || (!switching && contextReady),
              ids != itemSelection.ids || selectingAll else { return }
        let snapshot = toggling ? itemSelection.togglingLoaded(visibleItems, to: ids)
            : ItemSelection(visibleItems.filter { ids.contains($0.id) })
        display(snapshot)
    }

    func selectAllResults() async {
        guard !switching, contextReady, !selectingAll, !searching, appliedFilter == wantedFilter,
              editor == nil, history == nil, !changingTrash, trashPrompt == nil else { return }
        let visible = ItemSelection(visibleItems)
        guard let cursor = nextCursor else { display(visible); return }
        selectingAll = true
        let token = selection
        let generation = listGeneration
        let request = listRequest(appliedFilter)
        let filter = ItemFilterFfi(categoryId: categoryID, folder: folder, query: "")
        let core = core
        let result = await BlockingCore.run {
            Result { try visible.includingRemaining(core, request: request, filter: filter, after: cursor) }
        }
        guard token == selection, selectingAll else { return }
        selectingAll = false
        guard generation == listGeneration else { return }
        switch result {
        case .success(let snapshot): display(snapshot)
        case .failure(let failure):
            display(ItemSelection())
            error = strings.message(for: failure)
        }
    }

    private func filterChanged() {
        if itemSelection.multiple || selectingAll { select(nil) }
        refreshVisible()
    }

    /// A new item of `typeID`, or of the type zann-ui-core picks for the
    /// selected category.
    func startCreating(typeID: String? = nil) {
        guard !changingTrash, trashPrompt == nil, history == nil, editor == nil, !switching, contextReady, vaultID != nil else { return }
        let type = typeID ?? createTypeForCategory(categoryId: categoryID)
        open { try ItemEditorModel.create(typeID: type) }
    }

    func startEditing() async {
        guard editor == nil, canEdit, let id = detail?.id else { return }
        let core = core
        let wanted = storageID
        let token = selection
        let result = await BlockingCore.run {
            Result { try core.itemGet(id: id) }
        }
        guard wanted == storageID, token == selection, !switching, history == nil else { return }
        open { try ItemEditorModel.edit(try result.get()) }
    }

    func openHistory() {
        guard canEdit, editor == nil, let detail else { return }
        history = ItemHistoryModel(item: detail, core: core)
    }

    func closeHistory() {
        guard history?.restoring != true else { return }
        discardHistory()
    }

    private func discardHistory() {
        history?.close()
        history = nil
    }

    func restoreHistory(_ confirmed: ItemHistorySummaryFfi) async {
        guard let opened = history, await opened.restore(confirmed), history === opened else { return }
        discardHistory()
        await didWriteItem(opened.itemID)
    }

    func cancelEditing() {
        editor = nil
    }

    /// Saves the open form, then reloads the list and shows the saved item.
    func saveEditor() async {
        guard let editor, let item = await editor.save(with: core) else { return }
        self.editor = nil
        await didWriteItem(item.id)
    }

    func requestTrash(_ request: TrashRequest) async {
        guard canChangeTrash, let storageID, let vaultID,
              let vault = vaults.first(where: { $0.id == vaultID }) else { return }
        let generation = contextGeneration
        let core = core
        changingTrash = true
        defer { changingTrash = false }
        let result = await BlockingCore.run {
            Result { try request.prepare(core, storage: storageID, vault: vault) }
        }
        guard generation == contextGeneration else { return }
        switch result {
        case .success(let prompt):
            if prompt.needsConfirmation { trashPrompt = prompt }
            else { await applyTrash(prompt) }
        case .failure(let failure):
            trashPrompt = .failure(failure, storage: storageID, vault: vault)
        }
    }

    func confirmTrash(_ prompt: TrashPrompt) async {
        guard !changingTrash, prompt.storage == storageID, prompt.vault.id == vaultID,
              !switching, contextReady, !syncing, editor == nil, history == nil else { return }
        trashPrompt = nil
        changingTrash = true
        defer { changingTrash = false }
        await applyTrash(prompt)
    }

    private func applyTrash(_ prompt: TrashPrompt) async {
        guard let action = prompt.action else { return }
        let generation = contextGeneration
        let core = core
        let result = await BlockingCore.run {
            Result { try core.changeTrash(storage: prompt.storage, vault: prompt.vault.id, action: action) }
        }
        guard generation == contextGeneration else { return }
        switch result {
        case .success:
            schedule.localChange()
            if prompt.targets(itemSelection.ids) { show(nil) }
            await refreshLocalContents()
            await refreshSyncState()
        case .failure(let failure):
            await refreshLocalContents()
            trashPrompt = .failure(failure, storage: prompt.storage, vault: prompt.vault)
        }
    }

    private func didWriteItem(_ id: String) async {
        schedule.localChange()
        Task { await refreshSyncState() }
        guard await reload(filter: wantedFilter) else { return }
        // A saved item can fall outside the current category, folder or
        // search; the newest change heads the unfiltered first page.
        if !visibleItems.contains(where: { $0.id == id }) {
            if appliedFilter != .all {
                guard await reload(filter: .all) else { return }
            }
            clearListFilters()
            folder = .any
            categoryID = "all"
        }
        show(id)
    }

    /// Replaces the list with its start for `query`, as many items as are
    /// loaded now; a failure shows its error and keeps the list.
    func refreshLocalContents() async { _ = await reload(filter: wantedFilter) }

    private func reload(filter: VaultListFilter) async -> Bool {
        let request = listRequest(filter)
        let core = core
        let loaded = items.count
        let wanted = storageID
        let generation = contextGeneration
        let result = await BlockingCore.run {
            Result { try VaultContextLoader.load(core, request: request, keeping: loaded) }
        }
        guard wanted == storageID, generation == contextGeneration, !switching else { return false }
        switch result {
        case .success(let contents):
            apply(contents)
            return true
        case .failure(let failure):
            error = describe(failure)
            return false
        }
    }

    private func open(_ make: () throws -> ItemEditorModel) {
        do {
            editor = try make()
        } catch {
            self.error = describe(error)
        }
    }

    /// Loads `id` into the detail pane even when it is already selected, so a
    /// save shows the stored version.
    private func show(_ id: String?) {
        display(ItemSelection(visibleItems.filter { $0.id == id }))
    }

    private func display(_ snapshot: ItemSelection) {
        discardHistory()
        selectingAll = false
        itemSelection = snapshot
        error = nil
        selection += 1
        if let id = snapshot.singleID {
            loadDetail(id)
        } else {
            detailLoader.cancel()
            detail = nil
            detailLoading = false
        }
    }

    private func loadDetail(_ id: String) {
        detailLoading = true
        detailLoader.load(id) { [weak self] result in
            guard let self else { return }
            self.detailLoading = false
            switch result {
            case .success(let detail): self.detail = detail
            case .failure(let failure):
                self.detail = nil
                self.error = describe(failure)
            }
        }
    }

    private func applySyncState(_ state: StorageSyncStateFfi, storageID: String) {
        syncState = state
        canSync = true
        disconnected = state.link == .disconnected
            ? Disconnected(storageID: storageID, serverURL: state.serverUrl, pendingChanges: state.pendingChanges) : nil
    }

    /// Shows `contents` in place of everything loaded. A search started for
    /// the list it replaces is dropped, since the core may have switched
    /// vaults since; one for the query typed now starts again.
    private func applyContext(_ contents: Contents) {
        vaults = contents.vaults
        vaultID = contents.vault?.id
        storages = contents.storages
        storageID = contents.storage?.id
        syncState = contents.syncState
        canSync = contents.syncState != nil || contents.serverConnected
        if let state = contents.syncState, let storage = contents.storage {
            applySyncState(state, storageID: storage.id)
        } else {
            disconnected = nil
        }
        contextReady = true
        scope = contents.vault?.scope
    }

    private func apply(_ contents: Contents) {
        applyContext(contents)
        search?.cancel()
        search = nil
        searching = false
        replace(with: contents.page, filter: contents.filter)
        if wantedFilter != appliedFilter { searchFor(wantedFilter) }
    }

    /// Starts the list over at `page`, the first one for `query`.
    private func replace(with page: ItemPage, filter: VaultListFilter) {
        listGeneration += 1
        loadingMore = false
        appliedFilter = filter
        items = page.items
        take(page)
    }

    /// Takes the cursor and the counts of the page just added to `items`.
    /// Categories count the whole vault, or the matches of a search, as the
    /// core reports them; folders come from the loaded pages, and a search
    /// leaves them as browsing found them.
    private func take(_ page: ItemPage) {
        nextCursor = page.nextCursor
        counts = page.counts
        totalCount = page.totalCount
        categories = scope.map { categoryViews(counts: counts, scope: $0) } ?? []
        if appliedFilter == .all { folders = buildFolderTree(items: listMetadata) }
        refreshVisible()
    }

    /// The query the list now answers.
    var searchedQuery: String { appliedFilter.text }

    /// How many items match the search in the open category or folder; nil
    /// while browsing, or while a newer query is on its way to the core.
    var searchMatchCount: Int? {
        guard appliedFilter != .all, wantedFilter == appliedFilter, !searching else { return nil }
        if folder == .any {
            return categories.first { $0.id == categoryID }.map { Int($0.count) }
        }
        // The core counts categories, not folders, so a folder counts the
        // loaded matches, and only once every one is loaded.
        return nextCursor == nil ? visibleItems.count : nil
    }

    private var wantedFilter: VaultListFilter {
        VaultListFilter(text: query.trimmingCharacters(in: .whitespacesAndNewlines), updated: updatedRange)
    }

    func updateStrings(_ next: Strings) {
        strings = next
        if contextReady, !switching, !wantedFilter.text.isEmpty {
            searchFor(wantedFilter)
        }
    }

    /// A query the loaded items do not answer goes to the core after a pause;
    /// one they do drops any search still waiting.
    private func queryChanged() {
        if itemSelection.multiple || selectingAll { select(nil) }
        guard !switching, contextReady else { return }
        if wantedFilter == appliedFilter {
            search?.cancel()
            search = nil
            searching = false
        } else {
            searchFor(wantedFilter)
        }
        refreshVisible()
    }

    /// Replaces the list with the core's first page for `wanted`, unless the
    /// query changes again first. Clearing the query reloads at once.
    private func listRequest(_ filter: VaultListFilter) -> VaultListRequest {
        VaultListRequest(filter: filter, query: strings.vaultSearch(filter.text))
    }

    private func searchFor(_ wanted: VaultListFilter) {
        search?.cancel()
        searching = true
        listGeneration += 1
        loadingMore = false
        let delay: UInt64 = wanted.text == appliedFilter.text || wanted.text.isEmpty ? 0 : searchDebounceNanoseconds
        let request = listRequest(wanted)
        let core = core
        search = Task { [weak self] in
            if delay > 0 { try? await Task.sleep(nanoseconds: delay) }
            guard !Task.isCancelled else { return }
            let result = await BlockingCore.run {
                Result { try VaultContextLoader.page(core, request: request, cursor: nil, limit: itemsPageLimit) }
            }
            guard let self, !Task.isCancelled else { return }
            self.search = nil
            self.searching = false
            switch result {
            case .success(let page): self.replace(with: page, filter: wanted)
            case .failure(let failure): self.error = describe(failure)
            }
        }
    }

    /// The list shows `id`; near the end of what is loaded, the next page
    /// starts loading.
    func itemAppeared(_ id: String) {
        guard visibleItems.suffix(prefetchRows).contains(where: { $0.id == id }) else { return }
        loadMore()
    }

    /// Appends the next page of the list on screen, up to `itemCacheLimit`
    /// items. A page that lands after the list was replaced is dropped.
    private func loadMore() {
        guard !switching, contextReady, let cursor = nextCursor, !loadingMore, !searching, appliedFilter == wantedFilter, items.count < itemCacheLimit else {
            return
        }
        loadingMore = true
        let generation = listGeneration
        let request = listRequest(appliedFilter)
        let core = core
        Task { [weak self] in
            let result = await BlockingCore.run {
                Result { try VaultContextLoader.page(core, request: request, cursor: cursor, limit: itemsPageLimit) }
            }
            guard let self, generation == self.listGeneration else { return }
            self.loadingMore = false
            switch result {
            case .success(let page):
                self.items.append(contentsOf: page.items.prefix(itemCacheLimit - self.items.count))
                self.take(page)
            case .failure(let failure):
                self.error = describe(failure)
            }
        }
    }

    /// Filtering and folder projection only need metadata. Avoid serializing the
    /// loaded pages of pixels back across UniFFI on every search keystroke.
    private var listMetadata: [ItemSummary] { VaultContextLoader.metadata(items) }

    private func refreshVisible() {
        // The core's matches already answer the applied query; a newer one
        // narrows them until the core answers it.
        let narrowing = wantedFilter.text == appliedFilter.text ? "" : query
        let filter = ItemFilterFfi(categoryId: categoryID, folder: folder, query: narrowing)
        let previous = visibleItems
        visibleItems = updatedRange != appliedFilter.updated ? [] : filterItems(items: listMetadata, filter: filter).map { items[Int($0)] }
        if itemSelection.multiple {
            let before = Set(previous.map(\.id))
            let current = Dictionary(visibleItems.map { ($0.id, $0.revision) }, uniquingKeysWith: { first, _ in first })
            if itemSelection.targets.contains(where: {
                if let revision = current[$0.id] { return revision != $0.revision }
                return nextCursor == nil || before.contains($0.id)
            }) { select(nil) }
        } else if selectedItemID != nil {
            if let row = selectedRow {
                itemSelection = ItemSelection([row])
            } else { select(nil) }
        }
        // A category or folder whose items sit further down the vault fills
        // the list without waiting for a scroll.
        if visibleItems.count < minVisibleRows { loadMore() }
    }

}
