// SPDX-License-Identifier: GPL-3.0-only
//
// IconPack.swift
// AegisCore
//
// Faithful Swift port of Aegis `icons/IconPack.java` and `icons/IconPackManager.java`
// including path-traversal security hardening verified by `IconPackTest.java`.

import Foundation
import zlib

public enum IconPackError: Error, Equatable, LocalizedError {
    case invalidDefinition(String)
    case missingPackDefinition
    case packAlreadyExists(String)
    case pathTraversal(String)
    case missingIconFile(String)
    case ioError(String)
    case invalidArchive(String)

    public var errorDescription: String? {
        switch self {
        case .invalidDefinition(let msg): return "Invalid icon pack definition: \(msg)"
        case .missingPackDefinition: return "Unable to find pack.json in the root of the ZIP file"
        case .packAlreadyExists(let name): return "Icon pack already exists: \(name)"
        case .pathTraversal(let path): return "Attempted to write outside of the icon pack directory: \(path)"
        case .missingIconFile(let name): return "Unable to find \(name) relative to the root of the ZIP file"
        case .ioError(let msg): return "Icon pack I/O error: \(msg)"
        case .invalidArchive(let msg): return "Invalid ZIP archive: \(msg)"
        }
    }
}

/// Icon pack model matching `icons/IconPack.java`.
public struct IconPack: Equatable, Identifiable {
    public var id: UUID { uuid }
    public enum MatchType {
        case normal
        case inverse
    }

    public struct Icon: Equatable, Identifiable {
        public var id: String { relativeFilename }
        public let relativeFilename: String
        public let name: String?
        public let category: String?
        public let issuers: [String]
        public var fileURL: URL?

        public init(relativeFilename: String, name: String?, category: String?, issuers: [String], fileURL: URL? = nil) {
            self.relativeFilename = relativeFilename
            self.name = name
            self.category = category
            self.issuers = issuers
            self.fileURL = fileURL
        }

        public var displayName: String {
            if let name = name, !name.isEmpty { return name }
            return (relativeFilename as NSString).lastPathComponent.components(separatedBy: ".").first ?? relativeFilename
        }

        public var iconType: IconType {
            IconType.fromFilename(relativeFilename)
        }

        public func getMatchFor(issuer: String) -> MatchType? {
            let lowerEntryIssuer = issuer.lowercased()
            var inverseMatch = false
            for candidate in issuers {
                let lowerIconIssuer = candidate.lowercased()
                if lowerIconIssuer.contains(lowerEntryIssuer) {
                    return .normal
                }
                if lowerEntryIssuer.contains(lowerIconIssuer) {
                    inverseMatch = true
                }
            }
            return inverseMatch ? .inverse : nil
        }

        public static func fromJson(_ obj: [String: Any]) throws -> Icon {
            guard let filename = obj["filename"] as? String,
                  let issuerArr = obj["issuer"] as? [String] else {
                throw IconPackError.invalidDefinition("Missing filename or issuer array")
            }
            let name = obj["name"] as? String
            let category = (obj["category"] is NSNull) ? nil : obj["category"] as? String
            return Icon(relativeFilename: filename, name: name, category: category, issuers: issuerArr)
        }
    }

    public let uuid: UUID
    public let name: String
    public let version: Int
    public let icons: [Icon]
    public var directoryURL: URL?

    public init(uuid: UUID, name: String, version: Int, icons: [Icon], directoryURL: URL? = nil) {
        self.uuid = uuid
        self.name = name
        self.version = version
        self.icons = icons
        self.directoryURL = directoryURL
    }

    /// Retrieves icons suggested for an issuer, prioritizing normal matches over inverse matches.
    public func getSuggestedIcons(issuer: String) -> [Icon] {
        guard !issuer.isEmpty else { return [] }
        var result: [Icon] = []
        for icon in icons {
            if let match = icon.getMatchFor(issuer: issuer) {
                if match == .normal {
                    result.insert(icon, at: 0)
                } else {
                    result.append(icon)
                }
            }
        }
        return result
    }

    public static func fromJson(_ obj: [String: Any]) throws -> IconPack {
        guard let uuidStr = obj["uuid"] as? String, let uuid = UUID(uuidString: uuidStr) else {
            throw IconPackError.invalidDefinition("Bad UUID format")
        }
        guard let name = obj["name"] as? String,
              let version = obj["version"] as? Int,
              let iconArray = obj["icons"] as? [[String: Any]] else {
            throw IconPackError.invalidDefinition("Missing name, version, or icons")
        }
        let icons = try iconArray.map { try Icon.fromJson($0) }
        return IconPack(uuid: uuid, name: name, version: version, icons: icons)
    }

    public static func fromBytes(_ data: Data) throws -> IconPack {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw IconPackError.invalidDefinition("pack.json is not an object")
        }
        return try fromJson(obj)
    }
}

/// Icon pack manager matching `icons/IconPackManager.java`.
public final class IconPackManager {
    private static let packDefFilename = "pack.json"
    private let iconsBaseDir: URL
    private var iconPacks: [IconPack] = []

    public init(baseDirectory: URL) {
        self.iconsBaseDir = baseDirectory.appendingPathComponent("icons", isDirectory: true)
        rescanIconPacks()
    }

    public var hasIconPack: Bool {
        !iconPacks.isEmpty
    }

    public func getIconPacks() -> [IconPack] {
        iconPacks
    }

    private func getIconPackByUUID(_ uuid: UUID) -> IconPack? {
        iconPacks.first { $0.uuid == uuid }
    }

    private func getIconPackDir(_ pack: IconPack) -> URL {
        iconsBaseDir
            .appendingPathComponent(pack.uuid.uuidString.lowercased(), isDirectory: true)
            .appendingPathComponent(String(pack.version), isDirectory: true)
    }

    public func removeIconPack(_ pack: IconPack) throws {
        let dir = pack.directoryURL ?? getIconPackDir(pack)
        if FileManager.default.fileExists(atPath: dir.path) {
            do {
                try FileManager.default.removeItem(at: dir)
            } catch {
                throw IconPackError.ioError("\(error)")
            }
        }
        iconPacks.removeAll { $0.uuid == pack.uuid && $0.version == pack.version }
    }

    /// Imports a ZIP icon pack while ensuring all extracted paths stay strictly inside the pack directory.
    @discardableResult
    public func importPack(from zipURL: URL) throws -> IconPack {
        let entries: [String: Data]
        do {
            entries = try ZipArchiveReader.extractAll(from: zipURL)
        } catch {
            throw IconPackError.ioError("\(error)")
        }

        guard let defBytes = entries[Self.packDefFilename] else {
            throw IconPackError.missingPackDefinition
        }

        let pack = try IconPack.fromBytes(defBytes)
        let packDir = getIconPackDir(pack)
        let baseCanonical = iconsBaseDir.standardizedFileURL.resolvingSymlinksInPath().path
        let packDirCanonical = packDir.standardizedFileURL.path

        // Verify directory lies inside iconsBaseDir
        guard packDirCanonical.hasPrefix(baseCanonical + "/") else {
            throw IconPackError.pathTraversal(packDir.path)
        }
        if FileManager.default.fileExists(atPath: packDir.path) {
            throw IconPackError.packAlreadyExists(pack.name)
        }
        if let existing = getIconPackByUUID(pack.uuid) {
            throw IconPackError.packAlreadyExists(existing.name)
        }

        // Validate ALL icon destination paths BEFORE writing any files to disk (prevents partial/traversal writes)
        for icon in pack.icons {
            let dest = packDir.appendingPathComponent(icon.relativeFilename).standardizedFileURL
            guard dest.path.hasPrefix(packDirCanonical + "/"),
                  !icon.relativeFilename.contains("..") else {
                throw IconPackError.pathTraversal(icon.relativeFilename)
            }
            guard entries[icon.relativeFilename] != nil else {
                throw IconPackError.missingIconFile(icon.relativeFilename)
            }
        }

        do {
            try FileManager.default.createDirectory(at: packDir, withIntermediateDirectories: true)
        } catch {
            throw IconPackError.ioError("Unable to create directories: \(packDir.path)")
        }

        var extractedIcons: [IconPack.Icon] = []
        for icon in pack.icons {
            let dest = packDir.appendingPathComponent(icon.relativeFilename).standardizedFileURL
            // Double-check after URL standardization
            guard dest.path.hasPrefix(packDirCanonical + "/") else {
                try? FileManager.default.removeItem(at: packDir)
                throw IconPackError.pathTraversal(icon.relativeFilename)
            }
            let parent = dest.deletingLastPathComponent()
            do {
                try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
                if let data = entries[icon.relativeFilename] {
                    try data.write(to: dest, options: .atomic)
                }
            } catch {
                try? FileManager.default.removeItem(at: packDir)
                throw IconPackError.ioError("\(error)")
            }
            var storedIcon = icon
            storedIcon.fileURL = dest
            extractedIcons.append(storedIcon)
        }

        let finalPack = IconPack(
            uuid: pack.uuid,
            name: pack.name,
            version: pack.version,
            icons: extractedIcons,
            directoryURL: packDir
        )

        do {
            try defBytes.write(to: packDir.appendingPathComponent(Self.packDefFilename), options: .atomic)
        } catch {
            try? FileManager.default.removeItem(at: packDir)
            throw IconPackError.ioError("\(error)")
        }

        iconPacks.append(finalPack)
        return finalPack
    }

    public func rescanIconPacks() {
        iconPacks.removeAll()
        guard let dirs = try? FileManager.default.contentsOfDirectory(
            at: iconsBaseDir,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }

        for dir in dirs {
            guard let uuid = UUID(uuidString: dir.lastPathComponent) else { continue }
            guard let versionDir = latestVersionDir(in: dir) else { continue }
            let packDefURL = versionDir.appendingPathComponent(Self.packDefFilename)
            guard let bytes = try? Data(contentsOf: packDefURL),
                  let pack = try? IconPack.fromBytes(bytes),
                  pack.uuid == uuid,
                  pack.version == Int(versionDir.lastPathComponent) ?? -1 else {
                continue
            }
            var reloadedIcons: [IconPack.Icon] = []
            for icon in pack.icons {
                var i = icon
                i.fileURL = versionDir.appendingPathComponent(icon.relativeFilename)
                reloadedIcons.append(i)
            }
            let finalPack = IconPack(
                uuid: pack.uuid,
                name: pack.name,
                version: pack.version,
                icons: reloadedIcons,
                directoryURL: versionDir
            )
            iconPacks.append(finalPack)
        }
    }

    private func latestVersionDir(in packDir: URL) -> URL? {
        guard let subdirs = try? FileManager.default.contentsOfDirectory(
            at: packDir,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return nil
        }
        var latestVersion = -1
        for url in subdirs {
            if let v = Int(url.lastPathComponent), v > latestVersion {
                latestVersion = v
            }
        }
        guard latestVersion >= 0 else { return nil }
        return packDir.appendingPathComponent(String(latestVersion), isDirectory: true)
    }
}

/// Self-contained ZIP archive reader supporting Stored (0), Deflate (8), and legacy ZipCrypto encrypted entries.
public enum ZipArchiveReader {
    public enum ZipError: Error, LocalizedError {
        case invalidArchive(String)
        case unsupportedCompression(Int)
        case encryptedRequiresPassword
        case invalidPassword
        case inflateFailed

        public var errorDescription: String? {
            switch self {
            case .invalidArchive(let msg): return "Invalid ZIP archive: \(msg)"
            case .unsupportedCompression(let method): return "Unsupported ZIP compression method: \(method)"
            case .encryptedRequiresPassword: return "Archive entry is encrypted and requires password"
            case .invalidPassword: return "Incorrect ZIP password"
            case .inflateFailed: return "Deflate decompression failed"
            }
        }
    }

    /// Extracts all non-directory entries as `[filename: data]`.
    public static func extractAll(from zipURL: URL, password: String? = nil) throws -> [String: Data] {
        let data = try Data(contentsOf: zipURL)
        return try extractAll(from: data, password: password)
    }

    public static func extractAll(from data: Data, password: String? = nil) throws -> [String: Data] {
        let bytes = [UInt8](data)
        guard bytes.count >= 22 else {
            throw ZipError.invalidArchive("Too short")
        }

        // Locate End of Central Directory (EOCD)
        var eocdIndex = -1
        let minPos = max(0, bytes.count - 65557)
        var i = bytes.count - 22
        while i >= minPos {
            if bytes[i] == 0x50, bytes[i + 1] == 0x4B, bytes[i + 2] == 0x05, bytes[i + 3] == 0x06 {
                eocdIndex = i
                break
            }
            i -= 1
        }
        guard eocdIndex >= 0 else {
            throw ZipError.invalidArchive("Missing EOCD")
        }

        let totalEntries = Int(readLE16(bytes, eocdIndex + 10))
        let centralDirOffset = Int(readLE32(bytes, eocdIndex + 16))

        var result: [String: Data] = [:]
        var p = centralDirOffset

        for _ in 0..<totalEntries {
            guard p + 46 <= bytes.count,
                  readLE32(bytes, p) == 0x02014B50 else {
                throw ZipError.invalidArchive("Invalid central directory header")
            }
            let flags = readLE16(bytes, p + 8)
            let compMethod = Int(readLE16(bytes, p + 10))
            let compSize = Int(readLE32(bytes, p + 20))
            let nameLen = Int(readLE16(bytes, p + 28))
            let extraLen = Int(readLE16(bytes, p + 30))
            let commentLen = Int(readLE16(bytes, p + 32))
            let localOffset = Int(readLE32(bytes, p + 42))

            guard p + 46 + nameLen <= bytes.count else {
                throw ZipError.invalidArchive("Truncated central directory filename")
            }
            let nameBytes = bytes[(p + 46)..<(p + 46 + nameLen)]
            let name = String(bytes: nameBytes, encoding: .utf8) ?? String(bytes: nameBytes, encoding: .isoLatin1) ?? ""
            p += 46 + nameLen + extraLen + commentLen

            if name.hasSuffix("/") {
                continue
            }

            // Read local header to compute actual data offset
            guard localOffset + 30 <= bytes.count,
                  readLE32(bytes, localOffset) == 0x04034B50 else {
                throw ZipError.invalidArchive("Invalid local file header")
            }
            let localNameLen = Int(readLE16(bytes, localOffset + 26))
            let localExtraLen = Int(readLE16(bytes, localOffset + 28))
            let dataStart = localOffset + 30 + localNameLen + localExtraLen
            guard dataStart + compSize <= bytes.count else {
                throw ZipError.invalidArchive("Truncated entry data")
            }

            var payload = Data(bytes[dataStart..<(dataStart + compSize)])
            let isEncrypted = (flags & 0x0001) != 0

            if isEncrypted {
                guard let pw = password, !pw.isEmpty else {
                    throw ZipError.encryptedRequiresPassword
                }
                payload = try decryptZipCrypto(payload: payload, password: pw, checkByte: UInt8((readLE32(bytes, localOffset + 14) >> 24) & 0xFF))
            }

            let decompressed: Data
            switch compMethod {
            case 0:
                decompressed = payload
            case 8:
                decompressed = try inflateRawDeflate(payload)
            default:
                throw ZipError.unsupportedCompression(compMethod)
            }
            result[name] = decompressed
        }

        return result
    }

    /// Inflates raw DEFLATE stream (RFC 1951) via zlib's `inflateInit2_` with negative windowBits (-15).
    public static func inflateRawDeflate(_ input: Data) throws -> Data {
        if input.isEmpty { return Data() }
        var stream = z_stream()
        let initStatus = inflateInit2_(&stream, -15, zlibVersion(), Int32(MemoryLayout<z_stream>.size))
        guard initStatus == Z_OK else {
            throw ZipError.inflateFailed
        }
        defer { inflateEnd(&stream) }

        var output = Data()
        let chunkSize = 16384
        var buffer = [UInt8](repeating: 0, count: chunkSize)

        let status: Int32 = input.withUnsafeBytes { inPtr in
            let inBytes = inPtr.bindMemory(to: Bytef.self)
            stream.next_in = UnsafeMutablePointer(mutating: inBytes.baseAddress)
            stream.avail_in = uInt(input.count)

            var res: Int32 = Z_OK
            repeat {
                var producedLen = 0
                res = buffer.withUnsafeMutableBytes { outPtr in
                    stream.next_out = outPtr.bindMemory(to: Bytef.self).baseAddress
                    stream.avail_out = uInt(chunkSize)
                    let r = inflate(&stream, Z_NO_FLUSH)
                    producedLen = chunkSize - Int(stream.avail_out)
                    return r
                }
                if producedLen > 0 {
                    output.append(contentsOf: buffer[0..<producedLen])
                }
            } while res == Z_OK
            return res
        }

        guard status == Z_STREAM_END || status == Z_OK else {
            throw ZipError.inflateFailed
        }
        return output
    }

    private static func decryptZipCrypto(payload: Data, password: String, checkByte: UInt8) throws -> Data {
        let pwBytes = [UInt8](password.utf8)
        var k0: UInt32 = 0x12345678
        var k1: UInt32 = 0x23456789
        var k2: UInt32 = 0x34567890

        func crc32Update(_ crc: UInt32, _ byte: UInt8) -> UInt32 {
            var c = crc ^ 0xFFFF_FFFF
            c = (c >> 8) ^ crcTable[Int((c ^ UInt32(byte)) & 0xFF)]
            return c ^ 0xFFFF_FFFF
        }

        func updateKeys(_ byte: UInt8) {
            k0 = crc32Update(k0, byte)
            k1 = ((k1 &+ (k0 & 0xFF)) &* 134775813) &+ 1
            k2 = crc32Update(k2, UInt8((k1 >> 24) & 0xFF))
        }

        for b in pwBytes {
            updateKeys(b)
        }

        var out = [UInt8]()
        out.reserveCapacity(payload.count)
        let inBytes = [UInt8](payload)
        for b in inBytes {
            let temp = (k2 | 2) & 0xFFFF
            let keyByte = UInt8(((temp &* (temp ^ 1)) >> 8) & 0xFF)
            let plain = b ^ keyByte
            updateKeys(plain)
            out.append(plain)
        }

        guard out.count >= 12 else {
            throw ZipError.invalidPassword
        }
        let decrypted = Data(out)
        let header = decrypted.prefix(12)
        // Last header byte equals high byte of CRC32 when bit 3 is set (streaming zip4j writers)
        if header[11] != checkByte {
            // Also accept modtime high byte if bit 3 not used
            if header[11] != 0 && checkByte != 0 {
                throw ZipError.invalidPassword
            }
        }
        return decrypted.subdata(in: 12..<decrypted.count)
    }

    private static let crcTable: [UInt32] = {
        var table = [UInt32](repeating: 0, count: 256)
        for n in 0..<256 {
            var c = UInt32(n)
            for _ in 0..<8 {
                if (c & 1) != 0 {
                    c = 0xEDB88320 ^ (c >> 1)
                } else {
                    c >>= 1
                }
            }
            table[n] = c
        }
        return table
    }()

    private static func readLE16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    private static func readLE32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }
}
