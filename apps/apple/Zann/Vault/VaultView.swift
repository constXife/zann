import SwiftUI
import ZannCoreKit

/// Vault home: navigation sidebar -> items list -> item detail, the region
/// order docs/ux/Layout-Responsive-Spec.md requires of every desktop client.
/// Column widths follow COSMIC's `layout` module.
struct VaultView: View {
    @ObservedObject var vault: VaultModel
    @EnvironmentObject private var app: AppModel
    @StateObject private var reveal = RevealModifier()

    var body: some View {
        NavigationSplitView {
            VaultSidebar(vault: vault, strings: app.strings)
                .navigationSplitViewColumnWidth(min: 180, ideal: 220, max: 300)
        } content: {
            ItemList(vault: vault, strings: app.strings)
                .navigationSplitViewColumnWidth(min: 320, ideal: 400, max: 560)
                // Creating adds to the list, so it sits over the list.
                .toolbar { createMenu }
        } detail: {
            Group {
                if vault.selectingAll {
                    ProgressView()
                } else if vault.itemSelection.multiple {
                    ItemSelectionView(vault: vault, strings: app.strings)
                } else if let history = vault.history {
                    ItemHistoryView(history: history, strings: app.strings, preferences: app.preferences,
                                    revealAll: reveal.isHeld, close: vault.closeHistory) { entry in
                        guard vault.history === history else { return }
                        await vault.restoreHistory(entry)
                    }
                    .id(ObjectIdentifier(history))
                } else {
                    ItemDetailView(vault: vault, strings: app.strings, preferences: app.preferences,
                                   revealAll: reveal.isHeld)
                }
            }
            .toolbar { detailToolbar }
        }
        .alert(app.strings(vault.trashPrompt?.key ?? "nav.trash"),
               isPresented: Binding(get: { vault.trashPrompt != nil },
                                    set: { if !$0 { vault.trashPrompt = nil } }),
               presenting: vault.trashPrompt) { prompt in
            if prompt.error == nil {
                Button(app.strings(prompt.key), role: .destructive) {
                    Task { await vault.confirmTrash(prompt) }
                }
                Button(app.strings("common.cancel"), role: .cancel) {}
            } else {
                Button(app.strings("common.close"), role: .cancel) {}
            }
        } message: { prompt in
            Text(prompt.message(app.strings))
        }
        .sheet(item: editor) { editor in
            ItemEditorView(editor: editor, vault: vault, strings: app.strings)
        }
    }

    private var createMenu: some ToolbarContent {
        ToolbarItem {
            if vault.categoryID == "trash" {
                EmptyTrashButton(vault: vault, strings: app.strings)
            } else {
                Menu {
                    ForEach(ItemEditorModel.typeIDs, id: \.self) { typeID in
                        Button {
                            vault.startCreating(typeID: typeID)
                        } label: {
                            Label(app.strings("types.\(typeID)"), systemImage: Symbols.item(typeID))
                        }
                    }
                } label: {
                    Label(app.strings("common.create"), systemImage: "plus")
                } primaryAction: {
                    vault.startCreating()
                }
                .help("\(app.strings("common.create")) (⌘N)")
                .disabled(vault.history != nil || vault.switching || !vault.contextReady || vault.vaultID == nil)
            }
        }
    }

    /// Item editing stays with the detail pane; locking uses app commands.
    private var detailToolbar: some ToolbarContent {
        ToolbarItemGroup {
            if vault.itemSelection.multiple || vault.selectingAll {
                EmptyView()
            } else if vault.selectedRow?.deleted == true {
                TrashActions(vault: vault, selection: vault.itemSelection, strings: app.strings)
            } else {
                Button(action: vault.openHistory) {
                    Label(app.strings("items.historyOpen"), systemImage: "clock.arrow.circlepath")
                }
                .help(app.strings("items.historyOpen"))
                .accessibilityIdentifier("item.history")
                .disabled(!vault.canEdit || vault.editor != nil)

                Button {
                    Task { await vault.startEditing() }
                } label: {
                    Label(app.strings("common.edit"), systemImage: "pencil")
                }
                .help("\(app.strings("common.edit")) (⌘E)")
                .disabled(!vault.canEdit)
                if vault.selectedRow != nil {
                    TrashActions(vault: vault, selection: vault.itemSelection, strings: app.strings)
                }
            }
        }
    }

    /// Dismissing the sheet from outside the form (lock) discards the draft.
    private var editor: Binding<ItemEditorModel?> {
        Binding(get: { vault.editor }, set: { if $0 == nil { vault.cancelEditing() } })
    }
}

struct VaultSidebar: View {
    @ObservedObject var vault: VaultModel
    let strings: Strings

    /// One selection across both sections: a category clears the folder, a
    /// folder lists it across every live item.
    enum Selection: Hashable {
        case category(String)
        case folder(FolderFilterFfi)
    }

    var body: some View {
        List(selection: selection) {
            ForEach(vault.categories, id: \.id) { category in
                Label(strings(category.labelKey), systemImage: Symbols.category(category.icon))
                    .badge(Int(category.count))
                    // A search counts its matches; a category with none fades.
                    .foregroundStyle(vault.searchMatchCount != nil && category.count == 0 ? .secondary : .primary)
                    .tag(Selection.category(category.id))
                    .contextMenu {
                        if category.id == "trash" { EmptyTrashButton(vault: vault, strings: strings) }
                    }
            }
            if !vault.folders.tree.isEmpty {
                Section(strings("nav.folders")) {
                    OutlineGroup(vault.folders.tree, id: \.path, children: \.subfolders) { node in
                        Label(node.name, systemImage: "folder")
                            .badge(Int(node.totalCount))
                            .tag(Selection.folder(.path(path: node.path)))
                    }
                    if vault.folders.itemsWithoutFolder > 0 {
                        Label(strings("nav.noFolder"), systemImage: "tray")
                            .badge(Int(vault.folders.itemsWithoutFolder))
                            .tag(Selection.folder(.withoutFolder))
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .disabled(vault.switching || !vault.contextReady)
        .safeAreaInset(edge: .top) {
            VaultContextHeader(vault: vault, strings: strings)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                Divider()
                settingsButton
                    .buttonStyle(.borderless)
                    .controlSize(.regular)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
            }
            .background(.bar)
        }
    }

    @ViewBuilder private var settingsButton: some View {
        let label = Label(strings("common.settings") + "…", systemImage: "gearshape")
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
        if #available(macOS 14, *) {
            SettingsLink { label }
        } else {
            Button {
                NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
            } label: { label }
        }
    }

    private var selection: Binding<Selection?> {
        Binding(
            get: {
                vault.folder == .any ? .category(vault.categoryID) : .folder(vault.folder)
            },
            set: { selection in
                switch selection {
                case .category(let id):
                    vault.folder = .any
                    vault.categoryID = id
                case .folder(let folder):
                    vault.categoryID = "all"
                    vault.folder = folder
                case nil:
                    break
                }
            }
        )
    }
}

private extension FolderNodeFfi {
    /// `OutlineGroup` marks leaves by `nil` children, not an empty list.
    var subfolders: [FolderNodeFfi]? {
        children.isEmpty ? nil : children
    }
}
