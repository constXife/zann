import ImageIO
import UniformTypeIdentifiers
import XCTest
import ZannCoreKit
@testable import Zann

final class ItemIconImageTests: XCTestCase {
    private func png() throws -> Data {
        let space = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        let bitmap = try XCTUnwrap(CGContext(data: nil, width: 80, height: 40, bitsPerComponent: 8,
                                            bytesPerRow: 320, space: space,
                                            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        bitmap.setFillColor(red: 1, green: 0, blue: 0, alpha: 0.5)
        bitmap.fill(CGRect(x: 0, y: 0, width: 80, height: 40))
        let bytes = NSMutableData()
        let output = try XCTUnwrap(CGImageDestinationCreateWithData(bytes, UTType.png.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(output, try XCTUnwrap(bitmap.makeImage()), nil)
        XCTAssertTrue(CGImageDestinationFinalize(output))
        return bytes as Data
    }

    @MainActor
    func testImporterFitsWithoutStretchingAndPreservesDraftOnFailure() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".png")
        defer { try? FileManager.default.removeItem(at: url) }
        try png().write(to: url)
        let editor = try ItemEditorModel.create(typeID: "login")
        await editor.importIcon(.success(url))
        XCTAssertNil(editor.error)
        let pixels = try XCTUnwrap(editor.customIconRgba)
        let side = Int(itemIconSide())
        XCTAssertEqual(pixels.count, side * side * 4)
        XCTAssertEqual(pixels[3], 0)
        let center = (side / 2 * side + side / 2) * 4
        XCTAssertEqual(pixels[center], 255, accuracy: 1)
        XCTAssertEqual(pixels[center + 3], 128, accuracy: 1)
        await editor.importIcon(.failure(CocoaError(.userCancelled)))
        XCTAssertNil(editor.error)
        let denied = CocoaError(.fileReadNoPermission) as NSError
        await editor.importIcon(.failure(denied))
        XCTAssertEqual(editor.error, .iconRead(underlying: denied))
        XCTAssertEqual(editor.customIconRgba, pixels)
        try Data("not a picture".utf8).write(to: url)
        await editor.importIcon(.success(url))
        XCTAssertEqual(editor.error, .translated(key: "create.iconLimits"))
        XCTAssertEqual(editor.customIconRgba, pixels)
        XCTAssertFalse(editor.busy)
        editor.setIcon(nil)
        XCTAssertNil(editor.customIconRgba)
        XCTAssertNil(editor.error)
    }

    func testRejectsOversizedAndInvalidInputs() throws {
        XCTAssertThrowsError(try ItemIconImage.thumbnail(Data(count: 10_000_001)))
        let draft = try ItemDraftFfi.create(typeId: "login")
        XCTAssertThrowsError(try draft.setCustomIconRgba(pixels: Data(count: 4)))
        XCTAssertNil(draft.customIconRgba())
    }
}
