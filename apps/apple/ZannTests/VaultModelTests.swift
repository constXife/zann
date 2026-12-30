import XCTest
import ZannCoreKit
#if os(iOS)
@testable import ZannMobile
#else
@testable import Zann
#endif

/// VaultModel over the real core: categories and filtering come from
/// zann-ui-core, details from the stored payload, and a stale selection never
/// wins over the current one.
@MainActor
final class VaultModelTests: XCTestCase {
    private var directory: URL!
    private var core: CoreFacade!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("zann-vault-model-\(UUID().uuidString)", isDirectory: true)
        core = try createCore(
            dbPath: directory.appendingPathComponent("local.sqlite").path,
            keystore: MemoryKeystore(),
            secretStore: MemorySecretStore()
        )
        _ = try core.seedOfflineFixture(password: "correct horse battery")
        try createItem("login", path: "Work/GitHub", values: [
            "username": "alice", "password": "hunter2", "totp": "JBSWY3DPEHPK3PXP",
        ])
        try createItem("login", path: "Bank", values: ["username": "bob", "password": "s3cret"])
        try createItem("note", path: "Personal/Groceries", values: ["notes": "milk"])
    }

    override func tearDownWithError() throws {
        core = nil
        try? FileManager.default.removeItem(at: directory)
    }

    private func makeModel() throws -> VaultModel {
        VaultModel(core: core, contents: try VaultModel.load(core), strings: Strings(language: "en"))
    }

    func testADisconnectedReplicaKeepsOfflineEditsAndReportsPendingChanges() async throws {
        let model = try makeModel()
        await model.sync()
        XCTAssertTrue(model.canSync)
        XCTAssertNotNil(model.syncError)
        XCTAssertEqual(model.visibleItems.count, 3)
        await model.refreshSyncState()
        let indicator = try XCTUnwrap(model.indicator)
        XCTAssertEqual(indicator.state, .disconnected)
        XCTAssertEqual(indicator.action, .reconnect)
        XCTAssertTrue(indicator.needsAttention)
        XCTAssertEqual(model.syncState?.link, .disconnected)
        XCTAssertEqual(model.syncState?.pendingChanges, 3)
    }

    func testAReplicaOpensItsOnlyVaultAndRefusesAnUnknownOne() async throws {
        let model = try makeModel()
        XCTAssertEqual(model.vaults.map(\.id), [try XCTUnwrap(model.vaultID)])
        XCTAssertEqual(model.vaults.first?.scope, .personal)
        XCTAssertEqual(model.vaults.first?.itemCount, 3)
        let opened = try XCTUnwrap(model.vaultID)

        await model.selectVault(opened)
        XCTAssertNil(model.error)
        await model.selectVault(UUID().uuidString.lowercased())
        XCTAssertNotNil(model.error)
        XCTAssertEqual(model.vaultID, opened)
        XCTAssertEqual(core.currentVaultId(), opened)
        XCTAssertEqual(model.visibleItems.count, 3)
    }

    func testTrashRestoreAndPurgeRequireTheConfirmedRevision() async throws {
        let model = try makeModel()
        let original = try XCTUnwrap(model.visibleItems.first { $0.title == "Bank" })
        model.select(original.id)
        await model.requestTrash(.move(ItemSelection([original])))
        XCTAssertNil(model.trashPrompt)
        XCTAssertNil(model.selectedItemID)
        XCTAssertEqual(model.visibleItems.count, 2)
        model.categoryID = "trash"
        let removed = try XCTUnwrap(model.visibleItems.first)
        XCTAssertTrue(removed.deleted)
        await model.requestTrash(.restore(ItemSelection([removed])))
        XCTAssertTrue(model.visibleItems.isEmpty)
        model.categoryID = "all"
        let restored = try XCTUnwrap(model.visibleItems.first { $0.id == original.id })
        await model.requestTrash(.move(ItemSelection([restored])))
        model.categoryID = "trash"
        let trashed = try XCTUnwrap(model.visibleItems.first)
        await model.requestTrash(.purge(ItemSelection([trashed])))
        let confirmation = try XCTUnwrap(model.trashPrompt)
        XCTAssertTrue(confirmation.needsConfirmation)
        XCTAssertEqual(model.visibleItems.count, 1)
        await model.confirmTrash(confirmation)
        XCTAssertNil(model.trashPrompt)
        XCTAssertTrue(model.visibleItems.isEmpty)
        XCTAssertThrowsError(try core.itemGet(id: original.id))
    }

    func testEmptyTrashIncludesRowsOutsideSearchAndAllowsCancel() async throws {
        let model = try makeModel()
        for row in model.visibleItems where row.typeId == "login" {
            await model.requestTrash(.move(ItemSelection([row])))
        }
        model.categoryID = "trash"
        model.query = "Bank"
        await model.requestTrash(.empty)
        let first = try XCTUnwrap(model.trashPrompt)
        XCTAssertTrue(first.message(Strings(language: "en")).contains("2"))
        model.trashPrompt = nil
        model.query = ""
        await model.refreshLocalContents()
        XCTAssertEqual(model.visibleItems.count, 2)
        await model.requestTrash(.empty)
        let confirmation = try XCTUnwrap(model.trashPrompt)
        await model.confirmTrash(confirmation)
        XCTAssertTrue(model.visibleItems.isEmpty)
        model.categoryID = "all"
        XCTAssertEqual(model.visibleItems.map(\.typeId), ["note"])
    }

    func testPurgeRejectsStaleTargetsAndRollsBackWholeBatch() async throws {
        let model = try makeModel()
        for row in model.visibleItems {
            await model.requestTrash(.move(ItemSelection([row])))
        }
        let storage = try XCTUnwrap(model.storageID)
        let vault = try XCTUnwrap(model.vaultID)
        let rows = try core.trashTargets(storage: storage, vault: vault)
        let restored = try XCTUnwrap(rows.last)
        try core.changeTrash(storage: storage, vault: vault, action: .restore(items: [restored]))
        XCTAssertThrowsError(try core.changeTrash(storage: storage, vault: vault, action: .purge(items: rows)))
        XCTAssertEqual(try core.trashTargets(storage: storage, vault: vault).count, 2)
        XCTAssertThrowsError(try core.changeTrash(storage: storage, vault: UUID().uuidString, action: .purge(items: rows)))
        for row in rows { XCTAssertNoThrow(try core.itemGet(id: row.id)) }
    }

    func testMultiSelectionCancelsDetailAndActsOnlyOnConfirmedRows() async throws {
        let model = try makeModel()
        let logins = Set(model.visibleItems.filter { $0.typeId == "login" }.map(\.id))
        model.select(try XCTUnwrap(logins.first))
        model.selectItems(logins)
        XCTAssertNil(model.selectedItemID)
        XCTAssertFalse(model.detailLoading)
        XCTAssertNil(model.detail)
        XCTAssertFalse(model.canEdit)
        await model.requestTrash(.move(model.itemSelection))
        let first = try XCTUnwrap(model.trashPrompt)
        XCTAssertTrue(first.message(Strings(language: "ru")).contains("2"))
        XCTAssertEqual(model.visibleItems.count, 3)
        model.trashPrompt = nil
        model.select(nil)
        XCTAssertTrue(model.itemSelection.ids.isEmpty)
        model.selectItems(logins)
        await model.requestTrash(.move(model.itemSelection))
        await model.confirmTrash(try XCTUnwrap(model.trashPrompt))
        XCTAssertNil(model.trashPrompt)
        XCTAssertTrue(model.itemSelection.ids.isEmpty)
        XCTAssertEqual(model.visibleItems.map(\.typeId), ["note"])
        model.categoryID = "trash"
        await model.selectAllResults()
        XCTAssertEqual(model.itemSelection.ids, logins)
        await model.requestTrash(.restore(model.itemSelection))
        XCTAssertNil(model.trashPrompt)
        XCTAssertTrue(model.visibleItems.isEmpty)
        model.categoryID = "all"
        await model.selectAllResults()
        await model.requestTrash(.move(model.itemSelection))
        await model.confirmTrash(try XCTUnwrap(model.trashPrompt))
        model.categoryID = "trash"
        model.selectItems(logins)
        await model.requestTrash(.purge(model.itemSelection))
        let prompt = try XCTUnwrap(model.trashPrompt)
        XCTAssertTrue(prompt.message(Strings(language: "en")).contains("2"))
        await model.confirmTrash(prompt)
        XCTAssertEqual(model.visibleItems.map(\.typeId), ["note"])
    }

    func testSelectAllIncludesUnloadedMatchesAndRespectsFilters() async throws {
        try createVaultPastTheFirstPage()
        let model = try makeModel()
        XCTAssertEqual(model.visibleItems.count, 200)
        await model.selectAllResults()
        XCTAssertEqual(model.itemSelection.ids.count, 254)
        let excluded = try XCTUnwrap(model.visibleItems.first).id
        model.selectItems(Set(model.visibleItems.map(\.id)).subtracting([excluded]), toggling: true)
        XCTAssertEqual(model.itemSelection.ids.count, 253)
        XCTAssertFalse(model.itemSelection.ids.contains(excluded))
        model.folder = .path(path: "Filler")
        XCTAssertTrue(model.itemSelection.ids.isEmpty)
        await model.selectAllResults()
        XCTAssertEqual(model.itemSelection.ids.count, 250)
        model.folder = .any
        model.categoryID = "login"
        try await settled(model)
        await model.selectAllResults()
        XCTAssertEqual(model.itemSelection.ids.count, 3)
        model.query = "hetz"
        XCTAssertTrue(model.itemSelection.ids.isEmpty)
        try await settled(model)
        await model.selectAllResults()
        XCTAssertEqual(model.selectedRow?.title, "Hetzner")
    }

    func testSelectedBatchAbortsIfItemChangesDuringConfirmation() async throws {
        let model = try makeModel()
        await model.selectAllResults()
        await model.requestTrash(.move(model.itemSelection))
        let confirmation = try XCTUnwrap(model.trashPrompt)
        let changed = try XCTUnwrap(model.itemSelection.targets.last)
        try core.changeTrash(storage: confirmation.storage, vault: confirmation.vault.id, action: .move(items: [changed]))
        await model.confirmTrash(confirmation)
        XCTAssertNotNil(model.trashPrompt?.error)
        XCTAssertEqual(model.visibleItems.count, 2)
        XCTAssertTrue(model.itemSelection.ids.isEmpty)
    }

    func testBatchMoveAndRestoreRejectStaleLastRevisionAtomically() async throws {
        let model = try makeModel()
        let storage = try XCTUnwrap(model.storageID)
        let vault = try XCTUnwrap(model.vaultID)
        let all = ItemSelection(model.visibleItems).targets
        let last = try XCTUnwrap(all.last)
        try core.changeTrash(storage: storage, vault: vault, action: .move(items: [last]))
        XCTAssertThrowsError(try core.changeTrash(storage: storage, vault: vault, action: .move(items: all)))
        XCTAssertEqual(try core.trashTargets(storage: storage, vault: vault).count, 1)
        try core.changeTrash(storage: storage, vault: vault, action: .move(items: Array(all.dropLast())))
        let trash = try core.trashTargets(storage: storage, vault: vault)
        try core.changeTrash(storage: storage, vault: vault, action: .restore(items: [try XCTUnwrap(trash.last)]))
        XCTAssertThrowsError(try core.changeTrash(storage: storage, vault: vault, action: .restore(items: trash)))
        XCTAssertEqual(try core.trashTargets(storage: storage, vault: vault).count, 2)
    }

    func testCategoriesCountTheLoadedItems() throws {
        let model = try makeModel()
        let counts = Dictionary(uniqueKeysWithValues: model.categories.map { ($0.id, $0.count) })
        XCTAssertEqual(counts["all"], 3)
        XCTAssertEqual(counts["login"], 2)
        XCTAssertEqual(counts["note"], 1)
        XCTAssertEqual(model.categoryID, "all")
        XCTAssertEqual(model.visibleItems.count, 3)
    }

    func testCategoryAndSearchNarrowTheList() throws {
        let model = try makeModel()
        model.categoryID = "note"
        XCTAssertEqual(model.visibleItems.map(\.title), ["Groceries"])

        model.categoryID = "all"
        model.query = "git"
        XCTAssertEqual(model.visibleItems.map(\.title), ["GitHub"])
    }

    func testFoldersComeFromThePathsAndNarrowTheList() throws {
        let model = try makeModel()
        XCTAssertEqual(model.folders.tree.map(\.path), ["Personal", "Work"])
        XCTAssertEqual(model.folders.itemsWithoutFolder, 1)

        model.folder = .path(path: "Work")
        XCTAssertEqual(model.visibleItems.map(\.title), ["GitHub"])
        model.folder = .withoutFolder
        XCTAssertEqual(model.visibleItems.map(\.title), ["Bank"])
    }

    func testScrollingLoadsEveryItemPastTheFirstPage() async throws {
        try createVaultPastTheFirstPage()
        let model = try makeModel()
        XCTAssertEqual(model.totalCount, 254)
        XCTAssertEqual(model.visibleItems.count, 200)
        XCTAssertFalse(model.visibleItems.contains { $0.title == "Hetzner" })

        // Rows far from the end load nothing.
        model.itemAppeared(try XCTUnwrap(model.visibleItems.first).id)
        XCTAssertFalse(model.loadingMore)
        model.itemAppeared(try XCTUnwrap(model.visibleItems.last).id)
        try await settled(model)

        XCTAssertEqual(model.visibleItems.count, 254)
        XCTAssertEqual(Set(model.visibleItems.map(\.id)).count, 254)
        XCTAssertTrue(model.visibleItems.contains { $0.title == "Hetzner" })
        XCTAssertEqual(model.folders.tree.map(\.path), ["Cloud", "Filler", "Personal", "Work"])
    }

    func testSearchFindsAnItemPastTheLoadedPage() async throws {
        try createVaultPastTheFirstPage()
        let model = try makeModel()
        XCTAssertFalse(model.visibleItems.contains { $0.title == "Hetzner" })

        model.query = "hetz"
        // Until the core answers, only the loaded page narrows.
        XCTAssertTrue(model.searching)
        XCTAssertEqual(model.visibleItems.count, 0)
        XCTAssertNil(model.searchMatchCount)
        try await settled(model)
        XCTAssertEqual(model.visibleItems.map(\.title), ["Hetzner"])
        XCTAssertEqual(model.visibleItems.first?.caption, "root · Cloud")
        let counts = Dictionary(uniqueKeysWithValues: model.categories.map { ($0.id, $0.count) })
        XCTAssertEqual(counts["all"], 1)
        XCTAssertEqual(model.searchMatchCount, 1)
        XCTAssertEqual(model.searchedQuery, "hetz")
        model.categoryID = "note"
        XCTAssertEqual(model.searchMatchCount, 0)
        model.categoryID = "all"
        model.folder = .path(path: "Cloud")
        XCTAssertEqual(model.searchMatchCount, 1)
        model.folder = .withoutFolder
        XCTAssertEqual(model.searchMatchCount, 0)
        model.folder = .any

        model.query = ""
        try await settled(model)
        XCTAssertNil(model.searchMatchCount)
        XCTAssertEqual(model.visibleItems.count, 200)
        XCTAssertEqual(model.totalCount, 254)
    }

    func testVaultSearchFindsCustomLabelsAndNotesPastTheFirstPage() async throws {
        try createItem("card", path: "Carrier", values: ["PIN": "451028", "PUK": "984677"])
        try createItem("note", path: "Letter", values: ["text": "By the lake"])
        try createVaultPastTheFirstPage()
        let model = try makeModel()
        XCTAssertFalse(model.visibleItems.contains { $0.title == "Carrier" })
        model.query = "pin PUK"
        try await settled(model)
        XCTAssertEqual(model.visibleItems.map(\.title), ["Carrier"])
        XCTAssertEqual(model.visibleItems.first?.caption, "PIN · PUK")
        model.query = "lake"
        try await settled(model)
        XCTAssertEqual(model.visibleItems.map(\.title), ["Letter"])
        XCTAssertEqual(model.visibleItems.first?.caption, "In note")
        model.query = "451028"
        try await settled(model)
        XCTAssertTrue(model.visibleItems.isEmpty)
    }

    func testDateFilterCombinesWithTextAndClearsIndependently() async throws {
        let model = try makeModel()
        let calendar = Calendar.current
        let today = Date()
        let yesterday = try XCTUnwrap(calendar.date(byAdding: .day, value: -1, to: today))
        model.updatedRange = try XCTUnwrap(UpdatedRangeControl.interval(from: yesterday, through: yesterday, calendar: calendar))
        try await settled(model)
        XCTAssertEqual(model.searchMatchCount, 0)
        model.query = "Bank"
        try await settled(model)
        XCTAssertTrue(model.visibleItems.isEmpty)
        model.updatedRange = try XCTUnwrap(UpdatedRangeControl.interval(from: yesterday, through: today, calendar: calendar))
        try await settled(model)
        XCTAssertEqual(model.visibleItems.map(\.title), ["Bank"])
        model.updatedRange = nil
        try await settled(model)
        XCTAssertEqual(model.searchedQuery, "Bank")
        model.clearListFilters()
        try await settled(model)
        XCTAssertEqual(model.totalCount, 3)
    }

    func testDateFilterIncludesTheWholeLocalDayAcrossClockChanges() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try XCTUnwrap(TimeZone(identifier: "America/New_York"))
        let spring = try XCTUnwrap(calendar.date(from: DateComponents(year: 2026, month: 3, day: 8, hour: 12)))
        let autumn = try XCTUnwrap(calendar.date(from: DateComponents(year: 2026, month: 11, day: 1, hour: 12)))
        XCTAssertEqual(UpdatedRangeControl.interval(from: spring, through: spring, calendar: calendar)?.duration, 23 * 3600)
        XCTAssertEqual(UpdatedRangeControl.interval(from: autumn, through: autumn, calendar: calendar)?.duration, 25 * 3600)
        XCTAssertNil(UpdatedRangeControl.interval(from: autumn, through: spring, calendar: calendar))
    }

    func testASparseCategoryLoadsPagesUntilItsItemsShow() async throws {
        try createVaultPastTheFirstPage()
        let model = try makeModel()
        model.categoryID = "login"
        try await settled(model)
        XCTAssertEqual(Set(model.visibleItems.map(\.title)), ["Hetzner", "Bank", "GitHub"])
    }

    func testSelectionProjectsFieldsWithMaskingAndTotp() async throws {
        let model = try makeModel()
        let github = try XCTUnwrap(model.visibleItems.first { $0.title == "GitHub" })
        model.select(github.id)
        let detail = try await loadedDetail(model)

        XCTAssertEqual(detail.title, "GitHub")
        XCTAssertEqual(detail.fields.map(\.key), ["username", "password", "url", "totp"])
        XCTAssertFalse(detail.fields[0].masked)
        XCTAssertTrue(detail.fields[1].masked)
        XCTAssertNotNil(detail.fields[3].totp)
    }

    func testFilteringOutTheSelectedItemClearsTheDetail() async throws {
        let model = try makeModel()
        let github = try XCTUnwrap(model.visibleItems.first { $0.title == "GitHub" })
        model.select(github.id)
        _ = try await loadedDetail(model)

        model.categoryID = "note"
        XCTAssertNil(model.selectedItemID)
        XCTAssertNil(model.detail)
    }

    func testLatestSelectionWins() async throws {
        let model = try makeModel()
        let github = try XCTUnwrap(model.visibleItems.first { $0.title == "GitHub" })
        let bank = try XCTUnwrap(model.visibleItems.first { $0.title == "Bank" })
        model.select(github.id)
        model.select(bank.id)
        let detail = try await loadedDetail(model)
        XCTAssertEqual(detail.title, "Bank")
        // Give the superseded load time to land; it must not replace Bank.
        try await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(model.detail?.title, "Bank")
    }

    func testNewItemTakesTheCategoryTypeAndIsShownAfterSave() async throws {
        let model = try makeModel()
        model.categoryID = "note"
        model.startCreating()
        let editor = try XCTUnwrap(model.editor)
        XCTAssertEqual(editor.mode, .create)
        XCTAssertEqual(editor.typeID, "note")
        editor.name = "Shopping"
        editor.folder = "Personal"
        editor.setValue(try index(of: "text", in: editor), "eggs")

        await model.saveEditor()

        XCTAssertNil(model.editor)
        XCTAssertEqual(model.categoryID, "note")
        XCTAssertEqual(model.visibleItems.map(\.title).sorted(), ["Groceries", "Shopping"])
        let detail = try await loadedDetail(model)
        XCTAssertEqual(detail.title, "Shopping")
        XCTAssertEqual(detail.fields.first { $0.key == "text" }?.value, "eggs")
    }

    func testCategoryWithSeveralTypesCreatesItsFirstType() throws {
        let model = try makeModel()
        model.categoryID = "infra"
        model.startCreating()
        XCTAssertEqual(model.editor?.typeID, "ssh_key")
    }

    func testEmptyCategoryActionOpensItsAdvertisedType() throws {
        let model = try makeModel()
        model.categoryID = "card"
        XCTAssertTrue(model.visibleItems.isEmpty)
        let category = try XCTUnwrap(model.categories.first { $0.id == model.categoryID })
        let action = try XCTUnwrap(category.createAction)
        XCTAssertEqual(Strings(language: "en")(action.labelKey), "Create card")
        model.startCreating(typeID: action.typeId)
        XCTAssertEqual(model.editor?.typeID, "card")
    }

    func testSavedItemOutsideTheFilterResetsTheList() async throws {
        let model = try makeModel()
        model.categoryID = "note"
        model.folder = .path(path: "Personal")
        model.query = "gro"
        model.startCreating(typeID: "login")
        let editor = try XCTUnwrap(model.editor)
        editor.name = "Mail"
        editor.setValue(try index(of: "username", in: editor), "carol")

        await model.saveEditor()

        XCTAssertEqual(model.categoryID, "all")
        XCTAssertEqual(model.folder, .any)
        XCTAssertEqual(model.query, "")
        let detail = try await loadedDetail(model)
        XCTAssertEqual(detail.title, "Mail")
    }

    func testCustomIconFollowsOnlyTheSavedItemAndItsRevision() async throws {
        let model = try makeModel()
        let side = Int(itemIconSide())
        let pixels = Data(repeating: 192, count: side * side * 4)
        model.startCreating(typeID: "login")
        let created = try XCTUnwrap(model.editor)
        created.name = "Service"
        created.setValue(try index(of: "username", in: created), "alice")
        created.setIcon(pixels)
        await model.saveEditor()
        let detail = try await loadedDetail(model)
        XCTAssertEqual(detail.customIconRgba, pixels)
        XCTAssertEqual(model.visibleItems.filter { $0.customIconRgba != nil }.map(\.id), [detail.id])
        model.query = "Service"
        try await settled(model)
        XCTAssertEqual(model.visibleItems.first?.customIconRgba, pixels)
        model.query = ""
        try await settled(model)

        await model.startEditing()
        let discarded = try XCTUnwrap(model.editor)
        XCTAssertEqual(discarded.customIconRgba, pixels)
        discarded.setIcon(nil)
        model.cancelEditing()
        await model.startEditing()
        let edit = try XCTUnwrap(model.editor)
        XCTAssertEqual(edit.customIconRgba, pixels)
        edit.setIcon(nil)
        await model.saveEditor()
        let saved = try await loadedDetail(model)
        XCTAssertEqual(saved.id, detail.id)
        XCTAssertNil(saved.customIconRgba)
        XCTAssertTrue(model.visibleItems.allSatisfy { $0.customIconRgba == nil })

        model.openHistory()
        let history = try XCTUnwrap(model.history)
        await history.refresh()
        let initial = try XCTUnwrap(history.entries.first { $0.changeLabelKey == "items.historyChangeCreate" })
        await history.select(initial)
        XCTAssertEqual(history.preview?.customIconRgba, pixels)
    }

    func testEditingKeepsUntouchedFieldsAndShowsTheStoredVersion() async throws {
        let model = try makeModel()
        let github = try XCTUnwrap(model.visibleItems.first { $0.title == "GitHub" })
        model.select(github.id)
        _ = try await loadedDetail(model)

        await model.startEditing()
        let editor = try XCTUnwrap(model.editor)
        XCTAssertEqual(editor.mode, .edit(id: github.id))
        XCTAssertEqual(editor.name, "GitHub")
        XCTAssertEqual(editor.folder, "Work")
        XCTAssertEqual(editor.mainFieldIndices.map { editor.fields[$0].key }, ["username", "password"])
        XCTAssertEqual(editor.additionalFieldIndices.map { editor.fields[$0].key }, ["totp"])
        XCTAssertEqual(editor.websites?.first?.mode, .host)
        editor.setValue(try index(of: "url", in: editor), "https://auth.example.net/")
        editor.setMatchRules(0, mode: .registrableDomain, pattern: "")
        editor.addWebsite(.sso)
        let second = try XCTUnwrap(editor.websites?.last)
        editor.setValue(Int(second.urlIndex), "https://portal.example.net/")
        XCTAssertEqual(second.mode, .sso)
        XCTAssertEqual(editor.additionalFieldIndices.map { editor.fields[$0].key }, ["totp"])
        editor.name = "GitHub Enterprise"
        editor.folder = "Work/Accounts"
        editor.setValue(try index(of: "username", in: editor), "alice2")

        await model.saveEditor()

        XCTAssertNil(model.editor)
        XCTAssertEqual(model.selectedItemID, github.id)
        let detail = try await loadedDetail(model)
        await model.startEditing()
        XCTAssertEqual(model.editor?.websites?.map(\.mode), [.registrableDomain, .sso])
        XCTAssertTrue(detail.fields.contains { $0.websiteUrl == "https://portal.example.net/" && $0.signInLabel == "autofill.viaSso" })
        model.editor?.removeWebsite(0)
        XCTAssertEqual(model.editor?.websites?.map(\.mode), [.sso])
        XCTAssertEqual(detail.title, "GitHub Enterprise")
        XCTAssertEqual(detail.path, "Work/Accounts/GitHub Enterprise")
        let values = Dictionary(uniqueKeysWithValues: detail.fields.map { ($0.key, $0.value) })
        XCTAssertEqual(values["username"], "alice2")
        XCTAssertEqual(values["password"], "hunter2")
        XCTAssertEqual(values["totp"], "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(model.visibleItems.count, 3)
    }

    func testHistoryPreviewsAndRestoresTheConfirmedEvent() async throws {
        let model = try makeModel()
        let bank = try XCTUnwrap(model.visibleItems.first { $0.title == "Bank" })
        model.select(bank.id)
        _ = try await loadedDetail(model)
        await model.startEditing()
        let editor = try XCTUnwrap(model.editor)
        editor.setValue(try index(of: "password", in: editor), "updated-fixture")
        await model.saveEditor()
        let live = try await loadedDetail(model)
        XCTAssertEqual(live.fields.first { $0.key == "password" }?.value, "updated-fixture")

        model.openHistory()
        let history = try XCTUnwrap(model.history)
        await history.refresh()
        let created = try XCTUnwrap(history.entries.first { $0.changeLabelKey == "items.historyChangeCreate" })
        let edited = try XCTUnwrap(history.entries.first { $0.changeLabelKey == "items.historyChangeUpdate" })
        XCTAssertNotEqual(created.id, edited.id)
        await history.select(created)
        let password = try XCTUnwrap(history.preview?.fields.first { $0.key == "password" })
        XCTAssertEqual(password.value, "s3cret")
        XCTAssertTrue(password.masked)
        let generation = history.previewGeneration
        await history.refresh()
        XCTAssertEqual(history.previewGeneration, generation)

        await model.restoreHistory(edited)
        XCTAssertTrue(model.history === history)
        await model.restoreHistory(created)
        XCTAssertNil(model.history)
        XCTAssertNil(history.preview)
        let restored = try await loadedDetail(model)
        XCTAssertEqual(restored.id, bank.id)
        XCTAssertEqual(restored.fields.first { $0.key == "password" }?.value, "s3cret")

        model.openHistory()
        let reopened = try XCTUnwrap(model.history)
        await reopened.refresh()
        XCTAssertTrue(reopened.entries.contains { $0.changeLabelKey == "items.historyChangeRestore" && $0.pending })
        model.stopAutoSync()
        await reopened.refresh()
        XCTAssertNil(model.history)
        XCTAssertNil(reopened.preview)
        XCTAssertTrue(reopened.entries.isEmpty)
    }

    func testInvalidDraftStaysOpenWithTheTranslatedError() async throws {
        let model = try makeModel()
        model.startCreating(typeID: "note")
        let editor = try XCTUnwrap(model.editor)
        editor.name = "Empty"
        while !editor.fields.isEmpty {
            editor.removeField(0)
        }

        await model.saveEditor()

        XCTAssertTrue(model.editor === editor)
        XCTAssertEqual(editor.error, .translated(key: "errors.fields_required"))
        XCTAssertEqual(model.visibleItems.count, 3)
    }

    func testAnEmptyNameCannotSaveUnderTheFolderName() async throws {
        let model = try makeModel()
        model.startCreating(typeID: "login")
        let editor = try XCTUnwrap(model.editor)
        editor.folder = "Work"
        await model.saveEditor()
        XCTAssertTrue(model.editor === editor)
        XCTAssertEqual(editor.error, .translated(key: "errors.item_name_invalid"))
        XCTAssertEqual(model.visibleItems.count, 3)
    }

    func testAddingAMissingStandardFieldUsesTheSchemaAndPreservesOtherFields() throws {
        let editor = try ItemEditorModel.create(typeID: "login")
        editor.setValue(try index(of: "password", in: editor), "fixture-password")
        editor.removeField(try index(of: "username", in: editor))
        let definition = try XCTUnwrap(editor.missingSchemaFields.first)
        XCTAssertEqual(definition.key, "username")
        editor.addField(definition)
        XCTAssertEqual(editor.missingSchemaFields.map(\.key), ["totp_secret", "notes"])
        XCTAssertEqual(editor.fields[try index(of: "username", in: editor)].kind, .text)
        XCTAssertEqual(editor.fields[try index(of: "password", in: editor)].value, "fixture-password")
    }

    func testScannedCardFillsTheDraftWithoutReplacingATypedCardholder() throws {
        let editor = try ItemEditorModel.create(typeID: "card")
        editor.applyScannedCard(ScannedCardFfi(number: "4242424242424242", expiry: "05/28", cardholder: "JANE DOE", cvv: "123"))
        XCTAssertEqual(editor.fields[try index(of: "number", in: editor)].value, "4242424242424242")
        XCTAssertEqual(editor.fields[try index(of: "expiry", in: editor)].value, "05/28")
        XCTAssertEqual(editor.fields[try index(of: "cardholder", in: editor)].value, "JANE DOE")
        XCTAssertEqual(editor.fields[try index(of: "cvv", in: editor)].value, "123")

        editor.setValue(try index(of: "cardholder", in: editor), "Typed Name")
        editor.applyScannedCard(ScannedCardFfi(number: "5555555555554444", expiry: nil, cardholder: "JANE DOE", cvv: nil))
        XCTAssertEqual(editor.fields[try index(of: "number", in: editor)].value, "5555555555554444")
        XCTAssertEqual(editor.fields[try index(of: "expiry", in: editor)].value, "05/28")
        XCTAssertEqual(editor.fields[try index(of: "cvv", in: editor)].value, "123")
        XCTAssertEqual(editor.fields[try index(of: "cardholder", in: editor)].value, "Typed Name")
    }

    func testAScannedCardIsSavedOnceItHasAName() async throws {
        let model = try makeModel()
        model.startCreating(typeID: "card")
        let editor = try XCTUnwrap(model.editor)
        editor.applyScannedCard(ScannedCardFfi(number: "4242424242424242", expiry: "05/28", cardholder: nil, cvv: nil))
        await model.saveEditor()
        XCTAssertEqual(editor.error, .translated(key: "errors.item_name_invalid"))

        editor.name = "Travel card"
        await model.saveEditor()
        XCTAssertNil(editor.error)
        XCTAssertNil(model.editor)
        let detail = try await loadedDetail(model)
        XCTAssertEqual(detail.title, "Travel card")
        XCTAssertEqual(detail.fields.first?.value, "4242424242424242")
    }

    private func index(of key: String, in editor: ItemEditorModel) throws -> Int {
        try XCTUnwrap(editor.fields.firstIndex { $0.key == key }, "no \(key) field")
    }

    private func loadedDetail(_ model: VaultModel) async throws -> VaultModel.Detail {
        for _ in 0..<100 {
            if !model.detailLoading, let detail = model.detail { return detail }
            XCTAssertNil(model.error)
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        struct Timeout: Error {}
        XCTFail("detail did not load within 5 seconds")
        throw Timeout()
    }

    /// 254 items, newest first: 250 notes fill the first page, so the login
    /// created before them sits past it.
    private func createVaultPastTheFirstPage() throws {
        try createItem("login", path: "Cloud/Hetzner", values: ["username": "root"])
        for index in 0..<250 {
            try createItem("note", path: "Filler/Note \(index)", values: ["text": "filler"])
        }
    }

    /// Waits until no search or page is loading.
    private func settled(_ model: VaultModel) async throws {
        for _ in 0..<200 {
            if !model.searching && !model.loadingMore { return }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        struct Timeout: Error {}
        XCTFail("the list did not settle within 10 seconds")
        throw Timeout()
    }

    private func createItem(_ typeID: String, path: String, values: [String: String]) throws {
        let draft = try ItemDraftFfi.create(typeId: typeID)
        draft.setPath(path: path)
        for (key, value) in values {
            var index = draft.fields().firstIndex { $0.key == key }
            if index == nil {
                draft.addField()
                index = draft.fields().count - 1
                try draft.setFieldKey(index: UInt64(index!), key: key)
                try draft.setFieldKind(index: UInt64(index!), kind: key == "totp" ? .otp : .text)
            }
            try draft.setFieldValue(index: UInt64(index!), value: value)
        }
        _ = try core.itemCreate(create: draft.createRequest())
    }
}
