import AppKit
import SwiftUI

/// NSSearchField consumes arrow keys before SwiftUI's list can see them.
/// Route Down/Return from this window's search to its results, leaving text
/// editing, input-method composition, sheets and other windows untouched.
struct SearchResultNavigation: NSViewRepresentable {
    let listFocused: Bool
    let selectAll: () -> Void
    let moveToTrash: () -> Bool
    let clear: () -> Bool
    let selectFirst: () -> Bool

    func makeNSView(context: Context) -> MonitorView {
        MonitorView(navigation: self)
    }

    func updateNSView(_ view: MonitorView, context: Context) {
        view.navigation = self
    }

    final class MonitorView: NSView {
        var navigation: SearchResultNavigation
        private var monitor: Any?

        init(navigation: SearchResultNavigation) {
            self.navigation = navigation
            super.init(frame: .zero)
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                guard let self, self.route(event) else { return event }
                return nil
            }
        }

        required init?(coder: NSCoder) { nil }

        deinit {
            if let monitor { NSEvent.removeMonitor(monitor) }
        }

        func route(_ event: NSEvent) -> Bool {
            guard let window, event.window === window, window.attachedSheet == nil else { return false }
            let modifiers = event.modifierFlags.intersection([.command, .control, .option, .shift])
            if let editor = window.firstResponder as? NSTextView {
                return [UInt16(125), 36, 76].contains(event.keyCode) && modifiers.isEmpty &&
                    !editor.hasMarkedText() && editor.delegate is NSSearchField && navigation.selectFirst()
            }
            guard navigation.listFocused else { return false }
            if modifiers == .command, event.keyCode == 51 { return navigation.moveToTrash() }
            if modifiers == .command, event.characters(byApplyingModifiers: .command)?.lowercased() == "a" {
                navigation.selectAll()
                return true
            }
            return modifiers.isEmpty && event.keyCode == 53 && navigation.clear()
        }
    }
}
