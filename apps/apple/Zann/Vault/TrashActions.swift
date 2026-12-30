import SwiftUI
import ZannCoreKit

struct TrashActions: View {
    @ObservedObject var vault: VaultModel
    let selection: ItemSelection
    let strings: Strings

    var body: some View {
        Group {
            if selection.deleted {
                Button {
                    Task { await vault.requestTrash(.restore(selection)) }
                } label: {
                    Label(strings("items.restore"), systemImage: "arrow.uturn.backward")
                }
                .help(strings("items.restore"))
                .accessibilityIdentifier("item.restore")
                Button(role: .destructive) {
                    Task { await vault.requestTrash(.purge(selection)) }
                } label: {
                    Label(strings("items.deleteForever"), systemImage: "trash.slash")
                }
                .help(strings("items.deleteForever"))
                .accessibilityIdentifier("item.purge")
            } else {
                Button(role: .destructive) {
                    Task { await vault.requestTrash(.move(selection)) }
                } label: {
                    Label(strings("items.moveToTrash"), systemImage: "trash")
                }
                .help(strings("items.moveToTrash") + " (⌘⌫)")
                .accessibilityIdentifier("item.trash")
            }
        }
        .disabled(!vault.canChangeTrash || selection.ids.isEmpty)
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


struct ItemSelectionView: View {
    @ObservedObject var vault: VaultModel
    let strings: Strings

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "square.on.square")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text(strings("items.selectionCount", ["count": String(vault.itemSelection.ids.count)]))
                .font(.title2.weight(.semibold))
                .accessibilityIdentifier("items.selectionCount")
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) { actions }
                VStack(spacing: 12) { actions }
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var actions: some View {
        TrashActions(vault: vault, selection: vault.itemSelection, strings: strings)
            .labelStyle(.titleAndIcon)
            .controlSize(.large)
    }
}
