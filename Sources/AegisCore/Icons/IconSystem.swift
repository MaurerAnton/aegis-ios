// SPDX-License-Identifier: GPL-3.0-only
//
// IconSystem.swift
// AegisCore
//
// Complete Aegis icon management subsystem ported from:
// - ui/AssignIconsActivity.java & ui/models/AssignIconEntry.java
// - ui/dialogs/IconPickerDialog.java & ui/views/IconAdapter.java / IconPackAdapter.java
// - ui/tasks/IconOptimizationTask.java & helpers/BitmapHelper.java
// - ui/glide/SvgBytesDecoder.java (CoreGraphics SVG/image processing helpers)

import Foundation
import UIKit
import CoreGraphics

/// Category of icons inside an icon pack or custom gallery (matches `card_icon_category.xml`).
public struct IconCategory: Identifiable, Equatable, Hashable {
    public let id: String
    public let name: String
    public let packUUID: UUID?

    public init(id: String, name: String, packUUID: UUID? = nil) {
        self.id = id
        self.name = name
        self.packUUID = packUUID
    }
}

/// Model for assigning an icon to a vault entry in batch (matches `AssignIconEntry.java`).
public struct AssignIconEntry: Identifiable, Equatable {
    public let id: UUID
    public let issuer: String
    public let accountName: String
    public let currentIcon: VaultEntryIcon?
    public var suggestedIcons: [ResolvedIconCandidate]
    public var selectedCandidate: ResolvedIconCandidate?

    public init(
        entry: VaultEntry,
        suggestedIcons: [ResolvedIconCandidate] = [],
        selectedCandidate: ResolvedIconCandidate? = nil
    ) {
        self.id = entry.id
        self.issuer = entry.issuer
        self.accountName = entry.name
        self.currentIcon = entry.icon
        self.suggestedIcons = suggestedIcons
        self.selectedCandidate = selectedCandidate
    }
}

/// Unified candidate representation for either an icon pack icon or custom icon.
public struct ResolvedIconCandidate: Identifiable, Equatable {
    public let id: String
    public let packUUID: UUID?
    public let relativeFilename: String
    public let displayName: String
    public let category: String?
    public let issuers: [String]
    public let fileURL: URL?
    public let iconType: IconType

    public init(
        packUUID: UUID?,
        relativeFilename: String,
        displayName: String,
        category: String?,
        issuers: [String],
        fileURL: URL?,
        iconType: IconType
    ) {
        self.packUUID = packUUID
        self.id = "\(packUUID?.uuidString ?? "local")/\(relativeFilename)"
        self.relativeFilename = relativeFilename
        self.displayName = displayName
        self.category = category
        self.issuers = issuers
        self.fileURL = fileURL
        self.iconType = iconType
    }

    public static func == (lhs: ResolvedIconCandidate, rhs: ResolvedIconCandidate) -> Bool {
        lhs.id == rhs.id
    }
}

/// Result of decoding an icon file or raw bytes to a `VaultEntryIcon`.
public enum IconImageProcessor {
    public static let maxDimensions = VaultEntryIcon.maxDimensions

    /// Converts arbitrary image Data (PNG/JPEG) into a normalized, resized `VaultEntryIcon`,
    /// matching Aegis `BitmapHelper` + `VaultEntryIcon` max dimension 512px optimization.
    public static func processImageData(_ data: Data, maxDimension: Int = maxDimensions) throws -> VaultEntryIcon {
        guard let uiImage = UIImage(data: data) else {
            throw IconPackError.ioError("Unable to decode image data")
        }
        let type: IconType
        if data.starts(with: [0x89, 0x50, 0x4E, 0x47]) {
            type = .png
        } else if data.starts(with: [0xFF, 0xD8, 0xFF]) {
            type = .jpeg
        } else {
            type = .png
        }

        let width = Int(uiImage.size.width * uiImage.scale)
        let height = Int(uiImage.size.height * uiImage.scale)
        if width <= maxDimension && height <= maxDimension {
            return VaultEntryIcon(bytes: data, type: type)
        }

        let targetSize = Self.scaledSize(width: width, height: height, maxDimension: maxDimension)
        let renderer = UIGraphicsImageRenderer(size: targetSize)
        let resized = renderer.image { _ in
            uiImage.draw(in: CGRect(origin: .zero, size: targetSize))
        }
        let outputType: IconType = type == .jpeg ? .jpeg : .png
        let outData: Data?
        if outputType == .jpeg {
            outData = resized.jpegData(compressionQuality: 0.85)
        } else {
            outData = resized.pngData()
        }
        guard let bytes = outData else {
            throw IconPackError.ioError("Failed to re-encode resized icon")
        }
        return VaultEntryIcon(bytes: bytes, type: outputType)
    }

    /// Converts raw raster or simple SVG bytes from an icon pack into a valid `VaultEntryIcon`.
    public static func processPackIcon(at url: URL, type: IconType) throws -> VaultEntryIcon {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw IconPackError.ioError("Unable to read icon at \(url.lastPathComponent)")
        }
        if type == .png || type == .jpeg {
            if let processed = try? processImageData(data) {
                return processed
            }
            return VaultEntryIcon(bytes: data, type: type)
        }
        // SVG icons are carried as SVG payloads with .svg MIME type
        return VaultEntryIcon(bytes: data, type: .svg)
    }

    public static func scaledSize(width: Int, height: Int, maxDimension: Int) -> CGSize {
        guard width > 0 && height > 0 else {
            return CGSize(width: maxDimension, height: maxDimension)
        }
        let longest = max(width, height)
        if longest <= maxDimension {
            return CGSize(width: width, height: height)
        }
        let ratio = Double(maxDimension) / Double(longest)
        return CGSize(
            width: max(1, Int((Double(width) * ratio).rounded())),
            height: max(1, Int((Double(height) * ratio).rounded()))
        )
    }

    /// Checks whether an existing `VaultEntryIcon` needs optimization (dimensions > 512 or uncompressed PNG > 64KB).
    public static func needsOptimization(_ icon: VaultEntryIcon) -> Bool {
        if icon.type == .svg { return false }
        if icon.bytes.count > 65536 { return true }
        if let image = UIImage(data: icon.bytes) {
            let w = Int(image.size.width * image.scale)
            let h = Int(image.size.height * image.scale)
            return w > maxDimensions || h > maxDimensions
        }
        return false
    }
}

/// Custom icon store matching Aegis custom icon persistence under `filesDir/icons/custom`.
public final class CustomIconStore {
    private let customDir: URL
    private var customIcons: [VaultEntryIcon] = []

    public init(baseDirectory: URL) {
        self.customDir = baseDirectory.appendingPathComponent("icons", isDirectory: true)
            .appendingPathComponent("custom", isDirectory: true)
        rescan()
    }

    public func getAllCustomIcons() -> [VaultEntryIcon] {
        customIcons
    }

    @discardableResult
    public func addCustomIcon(_ icon: VaultEntryIcon) throws -> VaultEntryIcon {
        let processed = try IconImageProcessor.processImageData(icon.bytes)
        try FileManager.default.createDirectory(at: customDir, withIntermediateDirectories: true)
        let hashKey = Hex.encode(processed.hash)
        let ext = processed.type == .jpeg ? "jpg" : "png"
        let url = customDir.appendingPathComponent("\(hashKey).\(ext)")
        try processed.bytes.write(to: url, options: .atomic)
        if !customIcons.contains(where: { $0.hash == processed.hash }) {
            customIcons.append(processed)
        }
        return processed
    }

    public func removeCustomIcon(_ icon: VaultEntryIcon) throws {
        let hashKey = Hex.encode(icon.hash)
        let ext = icon.type == .jpeg ? "jpg" : "png"
        let url = customDir.appendingPathComponent("\(hashKey).\(ext)")
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
        customIcons.removeAll { $0.hash == icon.hash }
    }

    public func rescan() {
        customIcons.removeAll()
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: customDir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            return
        }
        for file in files {
            let ext = file.pathExtension.lowercased()
            let type: IconType
            if ext == "png" { type = .png }
            else if ext == "jpg" || ext == "jpeg" { type = .jpeg }
            else { continue }

            guard let bytes = try? Data(contentsOf: file) else { continue }
            let icon = VaultEntryIcon(bytes: bytes, type: type)
            customIcons.append(icon)
        }
        customIcons.sort { Hex.encode($0.hash) < Hex.encode($1.hash) }
    }
}

/// Coordinates icon pack lookup, custom icons, and batch assignment across the vault.
public final class IconResolver {
    private let iconPackManager: IconPackManager
    private let customIconStore: CustomIconStore
    private let cache: NSCache<NSString, NSData>

    public init(iconPackManager: IconPackManager, baseDirectory: URL) {
        self.iconPackManager = iconPackManager
        self.customIconStore = CustomIconStore(baseDirectory: baseDirectory)
        self.cache = NSCache<NSString, NSData>()
        self.cache.countLimit = 256
    }

    public var customIcons: [VaultEntryIcon] {
        customIconStore.getAllCustomIcons()
    }

    public func addCustomIcon(_ data: Data) throws -> VaultEntryIcon {
        try customIconStore.addCustomIcon(try IconImageProcessor.processImageData(data))
    }

    public func removeCustomIcon(_ icon: VaultEntryIcon) throws {
        try customIconStore.removeCustomIcon(icon)
    }

    /// Suggests icon pack candidates for an issuer across all installed packs.
    public func suggestedCandidates(forIssuer issuer: String) -> [ResolvedIconCandidate] {
        let trimmed = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        var normal: [ResolvedIconCandidate] = []
        var inverse: [ResolvedIconCandidate] = []

        for pack in iconPackManager.getIconPacks() {
            for icon in pack.icons {
                guard let match = icon.getMatchFor(issuer: trimmed) else { continue }
                let candidate = ResolvedIconCandidate(
                    packUUID: pack.uuid,
                    relativeFilename: icon.relativeFilename,
                    displayName: icon.displayName,
                    category: icon.category,
                    issuers: icon.issuers,
                    fileURL: icon.fileURL,
                    iconType: icon.iconType
                )
                if match == .normal {
                    normal.append(candidate)
                } else {
                    inverse.append(candidate)
                }
            }
        }
        return normal + inverse
    }

    /// Loads the actual `VaultEntryIcon` for a given candidate, caching packed icon bytes.
    public func resolveIcon(for candidate: ResolvedIconCandidate) -> VaultEntryIcon? {
        let cacheKey = candidate.id as NSString
        if let cached = cache.object(forKey: cacheKey) {
            let type: IconType = candidate.iconType == .invalid ? .png : candidate.iconType
            return VaultEntryIcon(bytes: cached as Data, type: type)
        }
        guard let url = candidate.fileURL else { return nil }
        let type: IconType = candidate.iconType == .invalid ? .png : candidate.iconType
        guard let icon = try? IconImageProcessor.processPackIcon(at: url, type: type) else {
            return nil
        }
        cache.setObject(icon.bytes as NSData, forKey: cacheKey)
        return icon
    }

    /// Builds batch assignment entries for all vault entries lacking icons or matching suggested pack icons.
    public func buildAssignIconEntries(from entries: [VaultEntry]) -> [AssignIconEntry] {
        entries.map { entry in
            let candidates = suggestedCandidates(forIssuer: entry.issuer)
            return AssignIconEntry(entry: entry, suggestedIcons: candidates, selectedCandidate: candidates.first)
        }
    }

    /// Optimizes oversized inline icons inside all entries (mirrors `IconOptimizationTask.java`).
    public func optimizeEntryIcons(in vault: VaultRepository) -> Int {
        var optimizedCount = 0
        for entry in vault.getEntries() {
            guard let icon = entry.icon, IconImageProcessor.needsOptimization(icon) else { continue }
            if let resized = try? IconImageProcessor.processImageData(icon.bytes) {
                _ = try? vault.editEntry(entry) { editable in
                    editable.icon = resized
                }
                optimizedCount += 1
            }
        }
        vault.setIconsOptimized(true)
        return optimizedCount
    }

    /// Groups icon pack icons into categories matching `icon_category` UI sectioning.
    public func allIconCategories() -> [IconCategory] {
        var seen = Set<String>()
        var categories: [IconCategory] = []
        for pack in iconPackManager.getIconPacks() {
            for icon in pack.icons {
                if let cat = icon.category, !cat.isEmpty, seen.insert(cat).inserted {
                    categories.append(IconCategory(id: "\(pack.uuid.uuidString)/\(cat)", name: cat, packUUID: pack.uuid))
                }
            }
        }
        return categories.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}
