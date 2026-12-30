import SwiftUI
import ZannCoreKit

/// The create and edit form, as a sheet over the vault so the selection
/// cannot change under an unsaved draft. Every edit goes straight into the
/// zann-ui-core draft, which also validates on save.
struct ItemEditorView: View {
    @ObservedObject var editor: ItemEditorModel
    @ObservedObject var vault: VaultModel
    let strings: Strings
    @EnvironmentObject private var app: AppModel
    @Environment(\.scenePhase) private var scenePhase

    /// Explicit per-field reveals; reset whenever field indices shift.
    @StateObject private var reveal = FieldRevealState()
    @State private var additionalExpanded = false
    #if os(iOS)
    @State private var scannerOpen = false
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            #if os(macOS)
            heading.padding([.horizontal, .top], 24).padding(.bottom, 16)
            #endif
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    #if os(iOS)
                    heading.padding(.top, 20)
                    #endif
                    ItemEditorLocation(editor: editor, strings: strings, onSetType: setType)
                    fieldList
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 16)
            }
            #if os(iOS)
            .scrollDismissesKeyboard(.interactively)
            #endif
            Divider()
            footer.padding(16)
        }
        #if os(macOS)
        .frame(minWidth: 640, idealWidth: 700, minHeight: 440, idealHeight: 560)
        #else
        .frame(maxWidth: 760)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        #endif
        .disabled(editor.busy)
        .onChange(of: scenePhase) { if $0 != .active { reveal.reset() } }
        .onDisappear { reveal.reset() }
        // Width changes with rotation and split view; the software keyboard only
        // shortens the form and must not re-mask the field being typed into.
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { _ in reveal.reset() }
        .onChange(of: editor.fields.map { $0.key }) { _ in reveal.reset() }
        #if os(iOS)
        .sheet(isPresented: $scannerOpen) {
            CardScannerView(
                strings: strings,
                onScanned: { card in
                    editor.applyScannedCard(card)
                    scannerOpen = false
                    revealScannedNumber()
                },
                onCancel: { scannerOpen = false }
            )
        }
        #endif
    }

    private var heading: some View {
        ItemEditorHeading(editor: editor, faviconRgba: originalItem?.faviconRgba, strings: strings)
    }

    private var originalItem: ItemSummary? {
        guard case .edit(let id) = editor.mode else { return nil }
        return vault.visibleItems.first { $0.id == id && $0.typeId == editor.typeID }
    }

    private var fieldList: some View {
        VStack(alignment: .leading, spacing: 16) {
            #if os(iOS)
            if editor.typeID == "card" {
                Button {
                    scannerOpen = true
                } label: {
                    Label(strings("create.scanCard"), systemImage: "camera.viewfinder")
                        .frame(maxWidth: .infinity)
                        .appleTouchTarget()
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("editor.scanCard")
            }
            #endif
            fieldRows(editor.mainFieldIndices, labeled: true)
            if let websites = editor.websites {
                ForEach(Array(websites.enumerated()), id: \.offset) { slot, site in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            fieldRows([Int(site.urlIndex)], labeled: true, labelKey: "fields.url")
                            Button {
                                reveal.reset()
                                editor.removeWebsite(slot)
                            } label: {
                                Image(systemName: "minus.circle").appleTouchTarget()
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel(strings("autofill.removeWebsite"))
                        }
                        Picker(strings("fields.match_rules"), selection: Binding(
                            get: { site.mode },
                            set: { editor.setMatchRules(slot, mode: $0, pattern: site.pattern) }
                        )) {
                            ForEach(ItemEditorModel.matchModes, id: \.mode) { option in
                                Text(strings(option.label)).tag(option.mode)
                            }
                        }
                        .pickerStyle(.menu)
                        if site.mode == .regex {
                            TextField(strings("autofill.pattern"), text: Binding(
                                get: { site.pattern },
                                set: { editor.setMatchRules(slot, mode: .regex, pattern: $0) }
                            ))
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                        }
                    }
                }
                ViewThatFits(in: .horizontal) {
                    HStack { addWebsiteButtons }
                    VStack(alignment: .leading) { addWebsiteButtons }
                }
            }
            DisclosureGroup(isExpanded: $additionalExpanded) {
                VStack(alignment: .leading, spacing: 8) {
                    fieldRows(editor.additionalFieldIndices, labeled: true)
                    Menu {
                        ForEach(editor.missingSchemaFields, id: \.key) { definition in
                            Button(strings(definition.label)) { editor.addField(definition) }
                        }
                        Button(strings("create.customFields")) { editor.addField() }
                    } label: {
                        Label(strings("create.addField"), systemImage: "plus")
                            .appleTouchTarget()
                    }
                    .fixedSize()
                }
                .padding(.top, 8)
            } label: {
                Text(strings("create.additionalFields"))
            }
        }
    }

    @ViewBuilder
    private var addWebsiteButtons: some View {
        Button { editor.addWebsite(.host) } label: {
            Label(strings("autofill.addWebsite"), systemImage: "plus").appleTouchTarget()
        }
        Button { editor.addWebsite(.sso) } label: {
            Label(strings("autofill.addSsoPortal"), systemImage: "plus").appleTouchTarget()
        }
    }

    private func fieldRows(_ indices: [Int], labeled: Bool, labelKey: String? = nil) -> some View {
        VStack(spacing: 0) {
            ForEach(indices, id: \.self) { index in
                let field = editor.fields[index]
                if index != indices.first { Divider().padding(.leading, 12) }
                FieldEditorRow(
                    field: field,
                    label: labeled ? (labelKey ?? editor.label(for: field.key)).map { strings($0) } : nil,
                    strings: strings,
                    revealed: reveal.revealed.contains(index),
                    key: binding(field, index, \.key, editor.setKey),
                    value: binding(field, index, \.value, editor.setValue),
                    kind: binding(field, index, \.kind, editor.setKind),
                    onToggleReveal: { toggleReveal(index) },
                    onRemove: { remove(index) },
                    onGenerated: { value in
                        reveal.reset()
                        editor.setValue(index, value)
                    }
                )
            }
        }
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color.zannFieldBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.zannSeparator)
        )
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let error = editor.error {
                Text(message(error))
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("editor.error")
            }
            ViewThatFits(in: .horizontal) {
                footerButtons.labelStyle(.titleOnly)
                footerButtons.labelStyle(.iconOnly)
            }.frame(maxWidth: .infinity, alignment: .trailing)
        }
    }

    private var footerButtons: some View {
        HStack {
                if editor.busy {
                    ProgressView().controlSize(.small)
                }
                Button { vault.cancelEditing() } label: {
                    Label(strings("common.cancel"), systemImage: "xmark")
                        .appleTouchTarget()
                }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("editor.cancel")
                Button { Task { await vault.saveEditor() } } label: {
                    Label(strings("common.save"), systemImage: "checkmark")
                        .appleTouchTarget()
                }
                    .keyboardShortcut(.defaultAction)
                    .accessibilityIdentifier("editor.save")
        }
    }

    private func message(_ error: ItemEditorModel.EditorError) -> String {
        switch error {
        case .translated(let key): return strings(key)
        case .message(let message): return message
        case .iconRead: return strings("create.iconReadFailed")
        }
    }

    /// Reads the rendered row, so a binding outliving a removed row never
    /// indexes past the fields; edits go to the draft, which republishes them.
    private func binding<T>(
        _ field: DraftFieldFfi,
        _ index: Int,
        _ read: KeyPath<DraftFieldFfi, T>,
        _ write: @escaping (Int, T) -> Void
    ) -> Binding<T> {
        Binding(
            get: { field[keyPath: read] },
            set: { write(index, $0) }
        )
    }

    private func setType(_ typeID: String) {
        editor.setType(typeID)
        reveal.reset()
        additionalExpanded = false
    }

    private func toggleReveal(_ index: Int) {
        reveal.toggle(index, seconds: app.preferences.autoHideRevealSeconds)
    }

    #if os(iOS)
    /// OCR can misread digits, so show the number for comparison with the card;
    /// the usual auto-hide still applies.
    private func revealScannedNumber() {
        guard let index = editor.fields.firstIndex(where: { $0.key == "number" }) else { return }
        reveal.reset()
        toggleReveal(index)
    }
    #endif

    private func remove(_ index: Int) {
        editor.removeField(index)
        reveal.reset()
    }
}
