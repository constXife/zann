import SwiftUI
import ZannCoreKit

struct WebsiteIconPicker: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var lookup: WebsiteIconLookup
    let strings: Strings
    let apply: (Data) -> Void

    init(address: String, strings: Strings, apply: @escaping (Data) -> Void) {
        _lookup = StateObject(wrappedValue: WebsiteIconLookup(address: address))
        self.strings = strings
        self.apply = apply
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(strings("create.iconTitle")).font(.title2.bold())
            VStack(alignment: .leading, spacing: 8) {
                Text(strings("create.iconAddress")).font(.headline)
                TextField("https://example.com/", text: $lookup.address)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .accessibilityLabel(strings("create.iconAddress"))
                    .accessibilityIdentifier("icon.address")
                    #if os(iOS)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    #endif
                Text(strings("create.iconPrivacy")).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if lookup.loading {
                ProgressView(strings("common.loading")).controlSize(.small)
                    .frame(maxWidth: .infinity)
            } else if let key = lookup.errorKey {
                Text(strings(key)).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("icon.error")
            } else if !lookup.choices.isEmpty {
                #if os(macOS)
                previews
                #else
                ScrollView { previews }
                #endif
            }
            HStack {
                Spacer()
                Button(strings("common.cancel")) { lookup.cancel(); dismiss() }
                    .keyboardShortcut(.cancelAction)
                if let pixels = lookup.selected {
                    Button(strings("create.iconUse")) { apply(pixels); dismiss() }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .accessibilityIdentifier("icon.apply")
                } else {
                    Button(strings("create.iconFind")) { Task { await lookup.find() } }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(lookup.loading || lookup.address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        .accessibilityIdentifier("icon.find")
                }
            }
        }
        .padding(24)
        #if os(macOS)
        .frame(width: 500)
        #endif
        .onDisappear { lookup.cancel() }
    }

    private var previews: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 94), spacing: 10)], spacing: 10) {
            ForEach(Array(lookup.choices.enumerated()), id: \.offset) { index, icon in
                let selected = index == lookup.selection
                Button { lookup.selection = index } label: {
                    VStack(spacing: 8) {
                        ItemIcon(typeID: "login", size: 56, customIconRgba: icon.pixels)
                        Text("\(icon.width) × \(icon.height)").font(.caption.monospacedDigit())
                    }
                    .padding(.vertical, 10)
                    .frame(maxWidth: .infinity)
                    .background(selected ? Color.accentColor.opacity(0.12) : Color.zannFieldBackground,
                                in: RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10)
                        .strokeBorder(selected ? Color.accentColor : Color.zannSeparator, lineWidth: selected ? 2 : 1))
                    .overlay(alignment: .topTrailing) {
                        if selected {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.accentColor)
                                .padding(5).accessibilityHidden(true)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
                .accessibilityIdentifier("icon.choice.\(index)")
            }
        }
    }
}
