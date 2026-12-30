import Foundation
import ZannCoreKit

/// Keep the revisions that were selected, including matches beyond the list's
/// icon cache. A later sync cannot silently retarget a destructive action.
struct ItemSelection {
    private(set) var ids: Set<String> = []
    private(set) var targets: [TrashTargetFfi] = []
    private(set) var deleted = false
    private(set) var title: String?

    var singleID: String? { ids.count == 1 ? ids.first : nil }
    var multiple: Bool { ids.count > 1 }

    init(_ rows: [ItemSummary] = []) {
        for row in rows { append(row) }
    }

    private mutating func append(_ row: ItemSummary) {
        guard ids.insert(row.id).inserted else { return }
        targets.append(TrashTargetFfi(id: row.id, revision: row.revision))
        deleted = row.deleted
        title = multiple ? nil : row.title
    }

    /// A Command-click changes just the clicked row. Keep any IDs outside
    /// SwiftUI's current page window that Select All already included.
    func togglingLoaded(_ loaded: [ItemSummary], to newIDs: Set<String>) -> Self {
        let loadedIDs = Set(loaded.map(\.id))
        var result = self
        result.targets.removeAll { loadedIDs.contains($0.id) && !newIDs.contains($0.id) }
        result.ids.subtract(loadedIDs.subtracting(newIDs))
        for row in loaded where newIDs.contains(row.id) { result.append(row) }
        if let id = result.singleID { result.title = loaded.first { $0.id == id }?.title }
        return result
    }

    /// Use exactly the list's search, date, category and folder predicates.
    /// Only one extra page of previews is retained while collecting IDs.
    func includingRemaining(_ core: CoreFacade, request: VaultListRequest,
                            filter: ItemFilterFfi, after cursor: String) throws -> Self {
        var result = self
        var next: String? = cursor
        while let current = next {
            let page = try VaultContextLoader.page(core, request: request, cursor: current, limit: itemsPageLimit)
            let indices = filterItems(items: VaultContextLoader.metadata(page.items), filter: filter)
            for index in indices { result.append(page.items[Int(index)]) }
            next = page.nextCursor
        }
        return result
    }
}

extension VaultContextLoader {
    static func metadata(_ rows: [ItemSummary]) -> [ItemSummary] {
        rows.map { row in
            var metadata = row
            metadata.customIconRgba = nil
            metadata.faviconRgba = nil
            return metadata
        }
    }
}
