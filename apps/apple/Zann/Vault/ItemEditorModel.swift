import Foundation
import ZannCoreKit

/// One open create or edit form over a zann-ui-core `ItemDraftFfi`. The draft
/// owns templates, validation and the payload; this type mirrors its fields
/// for SwiftUI and runs the blocking save off the main actor.
@MainActor
final class ItemEditorModel: ObservableObject, Identifiable {
    enum Mode: Equatable {
        case create
        case edit(id: String)
    }

    /// The item types a new draft can take, in schema order.
    private static let schemas = itemTypeSchemas()
    static let typeIDs = schemas.map(\.typeId)

    static let matchModes = loginMatchModes()

    /// Every kind the draft accepts, in the order COSMIC lists them.
    static let kinds: [FieldKindFfi] = [.text, .password, .url, .otp, .note]

    let mode: Mode
    @Published var name: String
    @Published var folder: String
    @Published private(set) var typeID: String
    @Published private(set) var fields: [DraftFieldFfi]
    @Published private(set) var websites: [LoginWebsiteFfi]?
    @Published private(set) var busy = false
    @Published private(set) var customIconRgba: Data?
    /// The draft error's translation key, or a core error's own message.
    @Published private(set) var error: EditorError?

    enum EditorError: Equatable {
        case translated(key: String)
        case message(String)
        // Retain the original picker or I/O diagnostic without displaying its file path.
        case iconRead(underlying: NSError)
    }

    private let draft: ItemDraftFfi

    private var mainDefinitions: [FieldDefinitionFfi] {
        let definitions = Self.schemas.first { $0.typeId == typeID }?.main ?? []
        return definitions.filter { websites == nil || $0.key != "url" }
    }

    private var advancedDefinitions: [FieldDefinitionFfi] {
        Self.schemas.first { $0.typeId == typeID }?.advanced ?? []
    }

    private var allSchemaDefinitions: [FieldDefinitionFfi] {
        mainDefinitions + advancedDefinitions
    }

    var mainFieldIndices: [Int] {
        mainDefinitions.compactMap { definition in fields.firstIndex { $0.key == definition.key } }
    }

    var additionalFieldIndices: [Int] {
        var managed = Set(mainFieldIndices)
        for site in websites ?? [] {
            managed.insert(Int(site.urlIndex))
            if let index = site.rulesIndex { managed.insert(Int(index)) }
        }
        return fields.indices.filter { !managed.contains($0) }
    }

    var missingSchemaFields: [FieldDefinitionFfi] {
        allSchemaDefinitions.filter { definition in
            (websites == nil || definition.key != "match_rules")
                && !fields.contains { $0.key == definition.key }
        }
    }

    func label(for key: String) -> String? {
        allSchemaDefinitions.first { $0.key == key }?.label
    }

    private init(mode: Mode, draft: ItemDraftFfi) {
        self.mode = mode
        self.draft = draft
        name = draft.name()
        customIconRgba = draft.customIconRgba()
        folder = draft.folder() ?? ""
        typeID = draft.typeId()
        fields = draft.fields()
        refreshWebsites()
    }

    static func create(typeID: String) throws -> ItemEditorModel {
        ItemEditorModel(mode: .create, draft: try ItemDraftFfi.create(typeId: typeID))
    }

    static func edit(_ item: ItemDetail) throws -> ItemEditorModel {
        ItemEditorModel(mode: .edit(id: item.id), draft: try ItemDraftFfi.edit(detail: item))
    }

    var iconWebsite: String { draft.iconWebsite() ?? "" }

    func setIcon(_ pixels: Data?) {
        apply {
            try draft.setCustomIconRgba(pixels: pixels)
            customIconRgba = pixels
        }
    }

    func importIcon(_ selection: Result<URL, Error>) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        let result = await BlockingCore.run {
            selection.flatMap { url in Result { try ItemIconImage.read(url) } }
        }
        guard !Task.isCancelled else { return }
        switch result {
        case .success(let pixels): setIcon(pixels)
        case .failure(ItemIconImage.Failure.unsupported): error = .translated(key: "create.iconLimits")
        case .failure(let failure) where (failure as? CocoaError)?.code == .userCancelled: break
        case .failure(let failure): error = .iconRead(underlying: failure as NSError)
        }
    }

    func setMatchRules(_ slot: Int, mode: MatchModeFfi, pattern: String) {
        apply { try draft.setLoginMatchRules(slot: UInt32(slot), mode: mode, pattern: pattern) }
    }

    func addWebsite(_ mode: MatchModeFfi) {
        apply { try draft.addWebsite(mode: mode) }
    }

    func removeWebsite(_ slot: Int) {
        apply { try draft.removeWebsite(slot: UInt32(slot)) }
    }

    func setType(_ value: String) {
        apply { _ = try draft.setType(typeId: value) }
    }

    func setKey(_ index: Int, _ value: String) {
        apply { try draft.setFieldKey(index: UInt64(index), key: value) }
    }

    func setValue(_ index: Int, _ value: String) {
        apply { try draft.setFieldValue(index: UInt64(index), value: value) }
    }

    func setKind(_ index: Int, _ kind: FieldKindFfi) {
        apply { try draft.setFieldKind(index: UInt64(index), kind: kind) }
    }

    func addField() {
        draft.addField()
        fields = draft.fields()
    }

    func addField(_ definition: FieldDefinitionFfi) {
        let index = fields.count
        addField()
        setKey(index, definition.key)
        setKind(index, definition.kind)
    }

    func removeField(_ index: Int) {
        apply { try draft.removeField(index: UInt64(index)) }
    }

    func applyScannedCard(_ card: ScannedCardFfi) {
        guard typeID == "card" else { return }
        if let number = card.number, let idx = fields.firstIndex(where: { $0.key == "number" }) {
            setValue(idx, number)
        }
        if let expiry = card.expiry, let idx = fields.firstIndex(where: { $0.key == "expiry" }) {
            setValue(idx, expiry)
        }
        if let cvv = card.cvv, let idx = fields.firstIndex(where: { $0.key == "cvv" }) {
            setValue(idx, cvv)
        }
        if let cardholder = card.cardholder,
           let idx = fields.firstIndex(where: { $0.key == "cardholder" }),
           fields[idx].value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            setValue(idx, cardholder)
        }
    }

    /// Validates, stores and returns the saved item; a failure stays in
    /// `error` and returns `nil`.
    func save(with core: CoreFacade) async -> ItemDetail? {
        guard !busy else { return nil }
        error = nil
        let store: @Sendable () throws -> ItemDetail
        do {
            try draft.setLocation(name: name, folder: folder)
            switch mode {
            case .create:
                let request = try draft.createRequest()
                store = { try core.itemCreate(create: request) }
            case .edit(let id):
                let request = try draft.updateRequest()
                store = { try core.itemUpdate(id: id, update: request) }
            }
        } catch {
            self.error = Self.editorError(error)
            return nil
        }
        busy = true
        defer { busy = false }
        let result = await BlockingCore.run { Result(catching: store) }
        switch result {
        case .success(let item):
            return item
        case .failure(let failure):
            error = Self.editorError(failure)
            return nil
        }
    }

    private func apply(_ edit: () throws -> Void) {
        do {
            try edit()
            error = nil
        } catch {
            self.error = Self.editorError(error)
        }
        typeID = draft.typeId()
        fields = draft.fields()
        refreshWebsites()
    }

    private func refreshWebsites() {
        do {
            websites = try draft.loginWebsites()
        } catch {
            websites = nil
            self.error = Self.editorError(error)
        }
    }

    private static func editorError(_ error: Error) -> EditorError {
        if case .Draft(_, let translationKey, _) = error as? CoreError {
            return .translated(key: translationKey)
        }
        return .message(describe(error))
    }
}
