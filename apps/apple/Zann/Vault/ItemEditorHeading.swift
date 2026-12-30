import SwiftUI
import ZannCoreKit

struct ItemEditorHeading: View {
    @ObservedObject var editor: ItemEditorModel
    let faviconRgba: Data?
    let strings: Strings
    @State private var choosing = false
    @State private var websiteOpen = false

    var body: some View {
        HStack(spacing: 14) {
            Menu {
                Button { choosing = true } label: {
                    Label(strings("create.iconFile"), systemImage: "photo")
                }
                Button { websiteOpen = true } label: {
                    Label(strings("create.iconWebsite"), systemImage: "globe")
                }
                .accessibilityIdentifier("editor.iconWebsite")
                if editor.customIconRgba != nil {
                    Divider()
                    Button { editor.setIcon(nil) } label: {
                        Label(strings("create.removeIcon"), systemImage: "arrow.uturn.backward")
                    }
                    .accessibilityIdentifier("editor.removeIcon")
                }
            } label: {
                ItemIcon(typeID: editor.typeID, size: 52, customIconRgba: editor.customIconRgba,
                         faviconRgba: faviconRgba, cardNetwork: cardNetwork)
                    .contentShape(Rectangle())
                    .overlay(alignment: .bottomTrailing) {
                        Image(systemName: "pencil.circle.fill")
                            .font(.system(size: 19))
                            .symbolRenderingMode(.palette)
                            .foregroundStyle(.white, Color.accentColor)
                            .background(Circle().fill(Color.zannPanelBackground).padding(-1.5))
                            .offset(x: 3, y: 3)
                    }
            }
            #if os(macOS)
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            #endif
            .help(strings("create.chooseIcon"))
            .accessibilityLabel(strings("create.chooseIcon"))
            .accessibilityIdentifier("editor.chooseIcon")
            .fileImporter(isPresented: $choosing, allowedContentTypes: ItemIconImage.types) { result in
                Task { await editor.importIcon(result) }
            }
            .sheet(isPresented: $websiteOpen) {
                WebsiteIconPicker(address: editor.iconWebsite, strings: strings) { editor.setIcon($0) }
            }
            Text(strings(editor.mode == .create ? "create.itemHeader" : "create.itemEditHeader"))
                .font(.title2.bold())
        }
    }

    private var cardNetwork: CardNetworkFfi? {
        guard let field = editor.fields.first(where: { $0.format == .cardNetwork && !$0.masked })
        else { return nil }
        return cardNetworkFromValue(value: field.value)
    }
}
