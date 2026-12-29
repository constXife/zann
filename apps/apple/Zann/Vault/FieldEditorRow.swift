import SwiftUI
import ZannCoreKit

struct FieldEditorRow: View {
    let field: DraftFieldFfi
    /// A schema label makes this a standard field; custom fields expose key and kind.
    let label: String?
    let strings: Strings
    let revealed: Bool
    @Binding var key: String
    @Binding var value: String
    @Binding var kind: FieldKindFfi
    let onToggleReveal: () -> Void
    let onRemove: () -> Void
    let onGenerated: (String) -> Void
    @State private var generatorOpen = false

    var body: some View {
        #if os(iOS)
        VStack(alignment: .leading, spacing: 8) {
            if let label {
                HStack {
                    Text(label).foregroundStyle(.secondary)
                    Spacer()
                    networkMark
                }
            } else {
                HStack {
                    TextField(strings("create.fieldKeyPlaceholder"), text: $key)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityLabel(strings("create.keyLabel"))
                    Button(action: onRemove) { Image(systemName: "minus.circle").appleTouchTarget() }
                        .accessibilityLabel(strings("create.removeRow"))
                }
            }
            HStack {
                valueEditor
                    .accessibilityLabel(label ?? strings("create.valueLabel"))
                    .accessibilityIdentifier("editor.value.\(field.key)")
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(iosKeyboardType)
                    .appleTouchTarget()
                if field.masked {
                    Button(action: onToggleReveal) {
                        Image(systemName: revealed ? "eye.slash" : "eye").appleTouchTarget()
                    }
                    .accessibilityLabel(strings(revealed ? "create.hideValue" : "create.revealValue"))
                    .accessibilityIdentifier("editor.reveal.\(field.key)")
                }
            }
            if let warningKey = validationWarningKey {
                Text(strings(warningKey))
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            if label == nil {
                Picker(strings("create.fieldType"), selection: $kind) {
                    ForEach(ItemEditorModel.kinds, id: \.self) { kind in
                        Text(strings(Self.kindKey(kind))).tag(kind)
                    }
                }.pickerStyle(.menu)
            }
        }
        .textFieldStyle(.roundedBorder)
        .padding(12)
        #else
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: field.multiline && !field.masked ? .top : .center, spacing: 8) {
                if let label {
                    Text(label)
                        .foregroundStyle(.secondary)
                        .frame(width: 120, alignment: .leading)
                } else {
                    TextField(strings("create.fieldKeyPlaceholder"), text: $key)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 140)
                        .accessibilityLabel(strings("create.keyLabel"))
                }
                valueEditor
                    .accessibilityLabel(label ?? strings("create.valueLabel"))
                networkMark
                Button(action: onToggleReveal) {
                    Image(systemName: revealed ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
                .help(strings(revealed ? "create.hideValue" : "create.revealValue"))
                // Same slot on every row so the value columns line up.
                .opacity(field.masked ? 1 : 0)
                .disabled(!field.masked)
                if field.canGenerate {
                    Button { generatorOpen.toggle() } label: {
                        Image(systemName: "dice")
                    }
                    .buttonStyle(.borderless)
                    .help(strings("create.generateSecret"))
                    .accessibilityLabel(strings("create.generateSecret"))
                    .popover(isPresented: $generatorOpen) {
                        GeneratorView(strings: strings) { value in
                            onGenerated(value)
                            generatorOpen = false
                        }
                    }
                }
                if label == nil {
                    Picker(strings("create.fieldType"), selection: $kind) {
                        ForEach(ItemEditorModel.kinds, id: \.self) { kind in
                            Text(strings(Self.kindKey(kind))).tag(kind)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 130)
                    Button(action: onRemove) {
                        Image(systemName: "minus.circle")
                    }
                    .buttonStyle(.borderless)
                    .help(strings("create.removeRow"))
                }
            }
            if let warningKey = validationWarningKey {
                Text(strings(warningKey))
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .padding(.leading, label != nil ? 128 : 148)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        #endif
    }

    @ViewBuilder private var valueEditor: some View {
        let placeholder = field.placeholderKey.map { strings($0) }
            ?? strings("create.fieldValuePlaceholder")
        if field.masked && !revealed {
            SecureField(placeholder, text: $value)
                .textFieldStyle(.roundedBorder)
                .font(.body.monospaced())
        } else if field.multiline {
            TextEditor(text: $value)
                .font(.body)
                .frame(minHeight: 80, maxHeight: 160)
                .overlay(
                    RoundedRectangle(cornerRadius: 5)
                        .strokeBorder(Color.zannSeparator)
                )
        } else {
            Group {
                if field.format == .cardNumber {
                    GroupedCardNumberField(placeholder: placeholder, value: $value)
                } else {
                    TextField(placeholder, text: $value)
                }
            }
                .textFieldStyle(.roundedBorder)
                .font(field.masked ? .body.monospaced() : .body)
        }
    }

    @ViewBuilder private var networkMark: some View {
        if !field.masked || revealed,
           let network = fieldCardNetwork(format: field.format, value: value) {
            CardNetworkMark(network: network)
        }
    }

    private var validationWarningKey: String? {
        let components = Calendar.current.dateComponents([.year, .month], from: Date())
        guard let year = components.year, let month = components.month else { return nil }
        return validateFieldValue(
            format: field.format,
            value: value,
            nowYear: Int32(year),
            nowMonth: UInt32(month)
        )
    }

    #if os(iOS)
    private var iosKeyboardType: UIKeyboardType {
        switch field.inputHint {
        case .numeric: return .asciiCapableNumberPad
        case .email: return .emailAddress
        case .phone: return .phonePad
        case .url: return .URL
        case .default: return .default
        }
    }
    #endif

    private static func kindKey(_ kind: FieldKindFfi) -> String {
        switch kind {
        case .text: return "create.kindText"
        case .password: return "create.kindPassword"
        case .url: return "create.kindUrl"
        case .otp: return "create.kindOtp"
        case .note: return "create.kindNote"
        }
    }
}

#if os(macOS)
/// Shows a card number in groups while it is typed, scanned or edited. A
/// focused text field ignores outside rewrites of its binding, so the grouped
/// text lives in local state; the draft strips the separators on save.
private struct GroupedCardNumberField: View {
    let placeholder: String
    @Binding var value: String
    @State private var text = ""

    var body: some View {
        // Publish each edit synchronously. A deferred onChange of the local text
        // can otherwise overwrite newer keystrokes when the draft refreshes.
        TextField(placeholder, text: Binding(
            get: { text },
            set: { typed in
                let grouped = Self.grouped(typed)
                text = grouped
                value = grouped
            }
        ))
        .onAppear { text = Self.grouped(value) }
        .onChange(of: value) { text = Self.grouped($0) }
    }

    private static func grouped(_ value: String) -> String {
        formatFieldDisplay(format: .cardNumber, value: value)
    }
}
#endif
