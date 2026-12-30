import Foundation
import ImageIO
import UniformTypeIdentifiers
import ZannCoreKit

/// Only the local file picker accepts image containers. Vault data is always fixed-size pixels.
enum ItemIconImage {
    static let side = Int(itemIconSide())
    static let types: [UTType] = [.png, .jpeg, .heic]
    private static let maxBytes = 10_000_000
    private static let maxPixels = 40_000_000

    enum Failure: Error { case unsupported, render }

    static func read(_ url: URL) throws -> Data {
        guard url.isFileURL else { throw Failure.unsupported }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let info = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard info.isRegularFile == true, let length = info.fileSize, (1...maxBytes).contains(length)
        else { throw Failure.unsupported }
        let file = try FileHandle(forReadingFrom: url)
        defer { file.closeFile() }
        guard let bytes = try file.read(upToCount: length + 1), bytes.count == length else {
            throw Failure.unsupported
        }
        return try thumbnail(bytes)
    }

    static func thumbnail(_ bytes: Data) throws -> Data {
        guard bytes.count <= maxBytes,
              let source = CGImageSourceCreateWithData(bytes as CFData, nil),
              let type = CGImageSourceGetType(source), types.contains(where: { $0.identifier == type as String }),
              let info = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = info[kCGImagePropertyPixelWidth] as? Int,
              let height = info[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0, width <= maxPixels / height else { throw Failure.unsupported }

        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: side
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary),
              CGImageSourceGetStatusAtIndex(source, 0) == .statusComplete,
              let space = CGColorSpace(name: CGColorSpace.sRGB) else { throw Failure.render }

        let scale = CGFloat(side) / CGFloat(max(image.width, image.height))
        let w = max(1, (CGFloat(image.width) * scale).rounded())
        let h = max(1, (CGFloat(image.height) * scale).rounded())
        let rect = CGRect(x: floor((CGFloat(side) - w) / 2), y: floor((CGFloat(side) - h) / 2),
                          width: w, height: h)
        var pixels = Data(count: side * side * 4)
        try pixels.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            let format = CGBitmapInfo.byteOrder32Big.rawValue | CGImageAlphaInfo.premultipliedLast.rawValue
            guard let context = CGContext(data: buffer.baseAddress, width: side, height: side,
                                          bitsPerComponent: 8, bytesPerRow: side * 4, space: space,
                                          bitmapInfo: format) else { throw Failure.render }
            context.interpolationQuality = .high
            context.draw(image, in: rect)
            // Core Graphics draws premultiplied pixels. The shared icon uses straight alpha.
            for i in stride(from: 0, to: buffer.count, by: 4) {
                let alpha = Int(buffer[i + 3])
                guard alpha > 0, alpha < 255 else { continue }
                for channel in i..<(i + 3) {
                    buffer[channel] = UInt8(clamping: (Int(buffer[channel]) * 255 + alpha / 2) / alpha)
                }
            }
        }
        return pixels
    }
}
