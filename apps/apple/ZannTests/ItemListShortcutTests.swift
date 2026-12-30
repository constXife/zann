import AppKit
import XCTest
@testable import Zann

@MainActor final class ItemListShortcutTests: XCTestCase {
    func testShortcutsStayWithTheFocusedList() throws {
        var actions: [String] = []
        func navigation(focused: Bool) -> SearchResultNavigation {
            SearchResultNavigation(listFocused: focused, selectAll: { actions.append("all") },
                moveToTrash: { actions.append("trash"); return true },
                clear: { actions.append("clear"); return true },
                selectFirst: { actions.append("first"); return true })
        }
        let view = SearchResultNavigation.MonitorView(navigation: navigation(focused: true))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 300, height: 100),
                              styleMask: .borderless, backing: .buffered, defer: false)
        window.contentView = view
        func key(_ code: UInt16, _ value: String, _ flags: NSEvent.ModifierFlags) throws -> Bool {
            let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero,
                modifierFlags: flags, timestamp: 0, windowNumber: window.windowNumber,
                context: nil, characters: value, charactersIgnoringModifiers: value,
                isARepeat: false, keyCode: code))
            return view.route(event)
        }
        XCTAssertTrue(try key(0, "a", .command))
        XCTAssertTrue(try key(51, "\u{7f}", .command))
        XCTAssertTrue(try key(53, "\u{1b}", []))
        XCTAssertFalse(try key(51, "\u{7f}", []))
        XCTAssertFalse(try key(51, "\u{7f}", [.shift, .command]))
        view.navigation = navigation(focused: false)
        XCTAssertFalse(try key(0, "a", .command))
        XCTAssertFalse(try key(51, "\u{7f}", .command))
        view.navigation = navigation(focused: true)
        let editor = NSTextView(frame: view.bounds)
        view.addSubview(editor)
        XCTAssertTrue(window.makeFirstResponder(editor))
        XCTAssertFalse(try key(0, "a", .command))
        XCTAssertFalse(try key(51, "\u{7f}", .command))
        XCTAssertFalse(try key(53, "\u{1b}", []))
        XCTAssertEqual(actions, ["all", "trash", "clear"])
    }
}
