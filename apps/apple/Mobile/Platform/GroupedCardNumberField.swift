import SwiftUI
import UIKit
import ZannCoreKit

/// Format the current UIKit edit before the next keystroke arrives. Rewriting
/// a focused SwiftUI TextField on a later render can replace newer input.
struct GroupedCardNumberField: UIViewRepresentable {
    let placeholder: String
    @Binding var value: String

    func makeCoordinator() -> Coordinator { Coordinator(value: $value) }

    func makeUIView(context: Context) -> UITextField {
        let input = UITextField()
        input.keyboardType = .asciiCapableNumberPad
        input.autocorrectionType = .no
        input.borderStyle = .roundedRect
        input.font = UIFontMetrics.default.scaledFont(for: .monospacedSystemFont(
            ofSize: 17, weight: .regular
        ))
        input.adjustsFontForContentSizeCategory = true
        input.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        input.addTarget(context.coordinator, action: #selector(Coordinator.edited(_:)), for: .editingChanged)
        return input
    }

    func updateUIView(_ input: UITextField, context: Context) {
        context.coordinator.value = $value
        input.placeholder = placeholder
        let display = formatFieldDisplay(format: .cardNumber, value: value)
        if input.text != display { input.text = display }
    }

    @MainActor
    final class Coordinator: NSObject {
        var value: Binding<String>

        init(value: Binding<String>) { self.value = value }

        @objc func edited(_ input: UITextField) {
            guard let typed = input.text, input.markedTextRange == nil else { return }
            let grouped = formatFieldDisplay(format: .cardNumber, value: typed)
            if grouped != typed {
                // Follow the same digit when grouping adds or removes spaces,
                // including after an edit in the middle of the number.
                let caret = input.selectedTextRange?.start ?? input.endOfDocument
                let offset = input.offset(from: input.beginningOfDocument, to: caret)
                let prefix = (typed as NSString).substring(to: offset)
                var remaining = prefix.filter(\.isNumber).count
                var position = 0
                for character in grouped {
                    if remaining == 0 { break }
                    if character.isNumber { remaining -= 1 }
                    position += 1
                }
                input.text = grouped
                if let next = input.position(from: input.beginningOfDocument, offset: position) {
                    input.selectedTextRange = input.textRange(from: next, to: next)
                }
            }
            value.wrappedValue = grouped
        }
    }
}
