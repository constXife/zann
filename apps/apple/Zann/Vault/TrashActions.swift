import SwiftUI
import ZannCoreKit

struct TrashActions: View {
    @ObservedObject var vault: VaultModel
    let item: ItemSummary
    var useShortcut = false
    let strings: Strings

    var body: some View {
        Group {
            if item.deleted {
                Button {
                    Task { await vault.requestTrash(.restore(item)) }
                } label: {
                    Label(strings("items.restore"), systemImage: "arrow.uturn.backward")
                }
                .help(strings("items.restore"))
                .accessibilityIdentifier("item.restore")
                Button(role: .destructive) {
                    Task { await vault.requestTrash(.purge(item)) }
                } label: {
                    Label(strings("items.deleteForever"), systemImage: "trash.slash")
                }
                .help(strings("items.deleteForever"))
                .accessibilityIdentifier("item.purge")
            } else {
                Button(role: .destructive) {
                    Task { await vault.requestTrash(.move(item)) }
                } label: {
                    Label(strings("items.moveToTrash"), systemImage: "trash")
                }
                .help(strings("items.moveToTrash") + " (⌘⌫)")
                .keyboardShortcut(useShortcut ? KeyboardShortcut(.delete, modifiers: .command) : nil)
                .accessibilityIdentifier("item.trash")
            }
        }
        .disabled(!vault.canChangeTrash)
    }
}

struct EmptyTrashButton: View {
    @ObservedObject var vault: VaultModel
    let strings: Strings

    private var isEmpty: Bool {
        guard vault.query.isEmpty, vault.updatedRange == nil, !vault.searching else { return false }
        return vault.categories.first { $0.id == "trash" }?.count == 0
    }

    var body: some View {
        Button(role: .destructive) {
            Task { await vault.requestTrash(.empty) }
        } label: {
            Label(strings("items.emptyTrash"), systemImage: "trash.slash")
                .labelStyle(.titleAndIcon)
        }
        .help(strings("items.emptyTrash"))
        .disabled(!vault.canChangeTrash || isEmpty)
        .accessibilityIdentifier("trash.empty")
    }
}
