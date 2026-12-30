import Foundation
import ZannCoreKit

enum TrashRequest {
    case move(ItemSummary)
    case restore(ItemSummary)
    case purge(ItemSummary)
    case empty

    func prepare(_ core: CoreFacade, storage: String, vault: VaultSummaryFfi) throws -> TrashPrompt {
        let action: TrashActionFfi
        let key: String
        let title: String?
        func target(_ row: ItemSummary) -> TrashTargetFfi {
            TrashTargetFfi(id: row.id, revision: row.revision)
        }
        switch self {
        case .move(let row):
            action = .move(item: target(row))
            key = "items.moveToTrash"
            title = row.title
        case .restore(let row):
            action = .restore(item: target(row))
            key = "items.restore"
            title = row.title
        case .purge(let row):
            action = .purge(items: [target(row)])
            key = "items.deleteForever"
            title = row.title
        case .empty:
            let rows = try core.trashTargets(storage: storage, vault: vault.id)
            action = .purge(items: rows)
            key = "items.emptyTrash"
            title = nil
        }
        return TrashPrompt(storage: storage, vault: vault, action: action, key: key, title: title)
    }
}

struct TrashPrompt {
    let storage: String
    let vault: VaultSummaryFfi
    let action: TrashActionFfi?
    let key: String
    let title: String?
    var error: Error?

    static func failure(_ error: Error, storage: String, vault: VaultSummaryFfi) -> Self {
        Self(storage: storage, vault: vault, action: nil, key: "items.trashFailed", title: nil, error: error)
    }

    var needsConfirmation: Bool {
        switch action {
        case .move: return vault.scope == .shared
        case .restore: return false
        case .purge(let rows): return !rows.isEmpty
        case nil: return true
        }
    }

    func targets(_ id: String?) -> Bool {
        switch action {
        case .move(let item), .restore(let item): return item.id == id
        case .purge(let items): return items.contains { $0.id == id }
        case nil: return false
        }
    }

    func message(_ strings: Strings) -> String {
        if let error { return strings.message(for: error) }
        let suffix = vault.scope == .shared ? "SharedConfirm" : "Confirm"
        var args = ["vault": vault.name]
        if case .purge(let rows) = action { args["count"] = String(rows.count) }
        let question = strings(key + suffix, args)
        return title.map { $0 + "\n\n" + question } ?? question
    }
}
