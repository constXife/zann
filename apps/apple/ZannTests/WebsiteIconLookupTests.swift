import XCTest
import ZannCoreKit
@testable import Zann

@MainActor final class WebsiteIconLookupTests: XCTestCase {
    func testPrefillAndLookupDoNotChangeLoginOrApplyBeforeConfirmation() async throws {
        let editor = try ItemEditorModel.create(typeID: "login")
        let slot = try XCTUnwrap(editor.websites?.first)
        let url = "https://accounts.example.com/login?temporary=private#fragment"
        editor.setValue(Int(slot.urlIndex), url)
        XCTAssertEqual(editor.iconWebsite, "https://accounts.example.com/")
        let side = Int(itemIconSide())
        let first = Data(repeating: 1, count: side * side * 4)
        let other = Data(repeating: 2, count: side * side * 4)
        let lookup = WebsiteIconLookup(address: editor.iconWebsite) { address, _ in
            XCTAssertEqual(address, "https://example.com/")
            return [WebsiteIconFfi(pixels: first, width: 512, height: 512),
                    WebsiteIconFfi(pixels: other, width: 192, height: 192)]
        }
        lookup.address = "https://example.com/"
        await lookup.find()
        XCTAssertNil(editor.customIconRgba)
        XCTAssertEqual(lookup.selected, first)
        lookup.selection = 1
        editor.setIcon(lookup.selected)
        XCTAssertEqual(editor.customIconRgba, other)
        XCTAssertEqual(editor.fields[Int(slot.urlIndex)].value, url)
        lookup.address = "https://another.example.com/"
        XCTAssertNil(lookup.selected)
        XCTAssertTrue(lookup.choices.isEmpty)
    }

    func testChangingAddressDiscardsDelayedResponse() async {
        let started = expectation(description: "request started")
        let gate = DispatchSemaphore(value: 0)
        let lookup = WebsiteIconLookup(address: "https://example.com/") { _, _ in
            started.fulfill()
            _ = gate.wait(timeout: .now() + 5)
            return [WebsiteIconFfi(pixels: Data([1]), width: 512, height: 512)]
        }
        let task = Task { await lookup.find() }
        await fulfillment(of: [started], timeout: 3)
        lookup.address = "https://other.example.com/"
        gate.signal()
        await task.value
        XCTAssertNil(lookup.selected)
        XCTAssertFalse(lookup.loading)
        XCTAssertNil(lookup.failure)
    }

    func testInvalidAddressRejectedByCoreBeforeNetwork() async {
        let lookup = WebsiteIconLookup(address: "file:///private/location")
        await lookup.find()
        XCTAssertEqual(lookup.errorKey, "create.iconInvalid")
        XCTAssertNil(lookup.selected)
    }
}
