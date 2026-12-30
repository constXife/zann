import Foundation
import ZannCoreKit

enum TrashRequest {
    case move(ItemSelection)
    case restore(ItemSelection)
    case purge(ItemSelection)
    case empty

    func prepare(_ core: CoreFacade, storage: String, vault: VaultSummaryFfi) throws -> TrashPrompt {
        let action: TrashActionFfi
        let key: String
        let title: String?
        switch self {
        case .move(let selection):
            action = .move(items: selection.targets)
            key = "items.moveToTrash"
            title = selection.title
        case .restore(let selection):
            action = .restore(items: selection.targets)
            key = "items.restore"
            title = selection.title
        case .purge(let selection):
            action = .purge(items: selection.targets)
            key = "items.deleteForever"
            title = selection.title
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
        case .move(let rows): return rows.count > 1 || vault.scope == .shared
        case .restore: return false
        case .purge(let rows): return !rows.isEmpty
        case nil: return true
        }
    }

    func targets(_ ids: Set<String>) -> Bool {
        switch action {
        case .move(let rows), .restore(let rows), .purge(let rows): return rows.contains { ids.contains($0.id) }
        case nil: return false
        }
    }

    func message(_ strings: Strings) -> String {
        if let error { return strings.message(for: error) }
        let suffix = vault.scope == .shared ? "SharedConfirm" : "Confirm"
        var args = ["vault": vault.name]
        var questionKey = key
        switch action {
        case .move(let rows), .purge(let rows):
            args["count"] = String(rows.count)
            if rows.count > 1 && key != "items.emptyTrash" { questionKey += "Selected" }
        default: break
        }
        let question = strings(questionKey + suffix, args)
        return title.map { $0 + "\n\n" + question } ?? question
    }
}
