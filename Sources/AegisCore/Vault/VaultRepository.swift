// SPDX-License-Identifier: GPL-3.0-only
//
// VaultRepository.swift
// AegisCore
//
// Faithful Swift port of:
// - vault/VaultRepository.java (load/save/export/exportFiltered/exportGoogleUris/exportHtml/CRUD)
// - vault/VaultBackupManager.java (versioned backups, file naming, retention pruning)
// - vault/VaultHtmlExporter.java (HTML backup export with embedded QR data URIs)
// - database/AuditLogEntry.java & AuditLogRepository.java (JSON-file persisted audit log)

import Foundation
import CoreImage
import CoreImage.CIFilterBuiltins
import UIKit

public enum VaultRepositoryError: Error, LocalizedError {
    case fileReadFailed(String)
    case fileWriteFailed(String)
    case encryptedVaultWithoutCredentials
    case invalidBackupFilename(String)
    case backupLocationMissing
    case invalidVersioningStrategy
    case backupPermissionDenied
    case backupAlreadyExists(String)

    public var errorDescription: String? {
        switch self {
        case .fileReadFailed(let msg): return "Failed to read vault file: \(msg)"
        case .fileWriteFailed(let msg): return "Failed to write vault file: \(msg)"
        case .encryptedVaultWithoutCredentials: return "The VaultFile is encrypted but credentials are nil"
        case .invalidBackupFilename(let name): return "Bad backup filename format: \(name)"
        case .backupLocationMissing: return "Backup location is not configured"
        case .invalidVersioningStrategy: return "Invalid backups versioning strategy"
        case .backupPermissionDenied: return "No persisted backup permissions"
        case .backupAlreadyExists(let name): return "Backup file already exists: \(name)"
        }
    }
}

/// Backup versioning strategy matching `BackupsVersioningStrategy.java`.
public enum BackupsVersioningStrategy: String, Codable, CaseIterable {
    case undefined = "UNDEFINED"
    case singleBackup = "SINGLE_BACKUP"
    case multipleBackups = "MULTIPLE_BACKUPS"
}

/// Vault repository matching `vault/VaultRepository.java`.
public final class VaultRepository {
    public static let filename = "aegis.json"
    public static let filenamePrefixExport = "aegis-export"
    public static let filenamePrefixExportPlain = "aegis-export-plain"
    public static let filenamePrefixExportUri = "aegis-export-uri"
    public static let filenamePrefixExportHtml = "aegis-export-html"

    public private(set) var vault: Vault
    private var creds: VaultFileCredentials?
    public let baseDirectory: URL

    public init(baseDirectory: URL, vault: Vault = Vault(), creds: VaultFileCredentials? = nil) {
        self.baseDirectory = baseDirectory
        self.vault = vault
        self.creds = creds
    }

    public var vaultFileURL: URL {
        baseDirectory.appendingPathComponent(Self.filename)
    }

    public static func fileExists(in directory: URL) -> Bool {
        let url = directory.appendingPathComponent(filename)
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) && !isDir.boolValue
    }

    public static func deleteFile(in directory: URL) throws {
        let url = directory.appendingPathComponent(filename)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    public static func readVaultFile(in directory: URL) throws -> VaultFile {
        let url = directory.appendingPathComponent(filename)
        do {
            let data = try Data(contentsOf: url)
            return try VaultFile.fromBytes(data)
        } catch let err as VaultRepositoryError {
            throw err
        } catch {
            throw VaultRepositoryError.fileReadFailed("\(error)")
        }
    }

    public static func writeToFile(in directory: URL, data: Data) throws {
        let url = directory.appendingPathComponent(filename)
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let tempURL = url.appendingPathExtension("tmp")
            try data.write(to: tempURL, options: .atomic)
            if FileManager.default.fileExists(atPath: url.path) {
                _ = try FileManager.default.replaceItemAt(url, withItemAt: tempURL)
            } else {
                try FileManager.default.moveItem(at: tempURL, to: url)
            }
        } catch {
            throw VaultRepositoryError.fileWriteFailed("\(error)")
        }
    }

    public static func fromFile(
        in directory: URL,
        file: VaultFile,
        creds: VaultFileCredentials? = nil
    ) throws -> VaultRepository {
        if file.isEncrypted && creds == nil {
            throw VaultRepositoryError.encryptedVaultWithoutCredentials
        }
        do {
            let obj = try file.getContent(creds: creds)
            let vault = try Vault.fromJson(obj)
            return VaultRepository(baseDirectory: directory, vault: vault, creds: creds)
        } catch let err as VaultRepositoryError {
            throw err
        } catch {
            throw VaultRepositoryError.fileReadFailed("\(error)")
        }
    }

    public func save() throws {
        let obj = vault.toJsonDict()
        let file = VaultFile()
        do {
            if isEncryptionEnabled, let creds = creds {
                try file.setContent(obj, creds: creds)
            } else {
                file.setContent(obj)
            }
            let bytes = try file.toBytes()
            try Self.writeToFile(in: baseDirectory, data: bytes)
        } catch let err as VaultRepositoryError {
            throw err
        } catch {
            throw VaultRepositoryError.fileWriteFailed("\(error)")
        }
    }

    /// Exports the vault encrypted with current credentials (or plaintext if unencrypted).
    public func export(creds: VaultFileCredentials? = nil, filter: ((VaultEntry) -> Bool)? = nil) throws -> Data {
        let effectiveCreds = creds?.exportable() ?? (filter == nil ? getCredentials()?.exportable() : nil)
        let file = VaultFile()
        do {
            let jsonDict = vault.toJsonDict(filter: filter)
            if let effectiveCreds = effectiveCreds {
                try file.setContent(jsonDict, creds: effectiveCreds)
            } else {
                file.setContent(jsonDict)
            }
            return try file.toBytes()
        } catch {
            throw VaultRepositoryError.fileWriteFailed("\(error)")
        }
    }

    /// Exports vault as newline-separated `otpauth://` URIs.
    public func exportGoogleUris(filter: ((VaultEntry) -> Bool)? = nil) -> String {
        var lines: [String] = []
        for entry in getEntries() {
            if let filter = filter, !filter(entry) { continue }
            let ga = GoogleAuthInfo(info: entry.info, accountName: entry.name, issuer: entry.issuer)
            if let uri = try? ga.getUri() {
                lines.append(uri.absoluteString)
            }
        }
        return lines.joined(separator: "\n")
    }

    /// Exports vault as an HTML document with embedded QR data URI images (matches `VaultHtmlExporter.java`).
    public func exportHtml(filter: ((VaultEntry) -> Bool)? = nil) -> String {
        let entries = getEntries().filter { filter?($0) ?? true }
        return VaultHtmlExporter.export(entries: entries)
    }

    /// Creates a Google Authenticator `otpauth-migration://` export URI for the given entries.
    public func exportGoogleMigrationUri(entries: [VaultEntry], batchId: Int32 = 0, batchIndex: Int32 = 0, batchSize: Int32 = 1) throws -> URL {
        let infos = entries.map { GoogleAuthInfo(info: $0.info, accountName: $0.name, issuer: $0.issuer) }
        let export = GoogleAuthInfo.Export(entries: infos, batchId: batchId, batchIndex: batchIndex, batchSize: batchSize)
        return try export.getUri()
    }

    public func addEntry(_ entry: VaultEntry) {
        vault.migrateOldGroup(entry)
        try? vault.entries.add(entry)
    }

    public func hasEntryByUUID(_ uuid: UUID) -> Bool {
        vault.entries.has(uuid)
    }

    public func getEntryByUUID(_ uuid: UUID) throws -> VaultEntry {
        try vault.entries.getByUUID(uuid)
    }

    @discardableResult
    public func removeEntry(_ entry: VaultEntry) throws -> VaultEntry {
        try vault.entries.remove(entry)
    }

    public func wipeContents() {
        vault.entries.wipe()
        vault.groups.wipe()
    }

    @discardableResult
    public func replaceEntry(_ entry: VaultEntry) throws -> VaultEntry {
        try vault.entries.replace(entry)
    }

    public func editEntry(_ entry: VaultEntry, editor: (VaultEntry) -> Void) throws -> VaultEntry {
        let copy = VaultEntry(id: entry.id, info: entry.info, name: entry.name, issuer: entry.issuer)
        copy.note = entry.note
        copy.icon = entry.icon
        copy.isFavorite = entry.isFavorite
        copy.usageCount = entry.usageCount
        copy.lastUsedTimestamp = entry.lastUsedTimestamp
        copy.groups = entry.groups
        editor(copy)
        try replaceEntry(copy)
        return copy
    }

    public func moveEntry(_ entry1: VaultEntry, to entry2: VaultEntry) throws {
        try vault.entries.move(entry1, entry2)
    }

    public func isEntryDuplicate(_ entry: VaultEntry) -> Bool {
        vault.entries.has(entry)
    }

    public func getEntries() -> [VaultEntry] {
        vault.entries.values
    }

    public func addGroup(_ group: VaultGroup) throws {
        try vault.groups.add(group)
    }

    public func getGroupByUUID(_ uuid: UUID) throws -> VaultGroup {
        try vault.groups.getByUUID(uuid)
    }

    public func findGroupByUUID(_ uuid: UUID) -> VaultGroup? {
        vault.groups.find(uuid)
    }

    public func findGroupByName(_ name: String) -> VaultGroup? {
        vault.groups.values.first { $0.name == name }
    }

    public func removeGroup(_ group: VaultGroup) throws {
        for entry in getEntries() where entry.groups.contains(group.id) {
            entry.removeGroup(group.id)
        }
        try vault.groups.remove(group)
    }

    public func removeGroup(uuid: UUID) throws {
        let group = try getGroupByUUID(uuid)
        try removeGroup(group)
    }

    public func replaceGroups(_ groups: [VaultGroup]) throws {
        vault.groups.wipe()
        for group in groups {
            try vault.groups.add(group)
        }
    }

    public func getGroups() -> [VaultGroup] {
        vault.groups.values
    }

    public func getUsedGroups() -> [VaultGroup] {
        var used = Set<UUID>()
        for entry in getEntries() {
            used.formUnion(entry.groups)
        }
        return getGroups().filter { used.contains($0.id) }
    }

    public var isGroupsMigrationFresh: Bool {
        vault.isGroupsMigrationFresh
    }

    public var areIconsOptimized: Bool {
        vault.iconsOptimized
    }

    public func setIconsOptimized(_ optimized: Bool) {
        vault.iconsOptimized = optimized
    }

    public func getCredentials() -> VaultFileCredentials? {
        creds?.clone()
    }

    public func setCredentials(_ newCreds: VaultFileCredentials?) {
        creds = newCreds?.clone()
    }

    public var isEncryptionEnabled: Bool {
        creds != nil
    }

    public var isBackupPasswordSet: Bool {
        guard let creds = creds else { return false }
        return !creds.slots.findBackupPasswordSlots().isEmpty
    }
}

/// HTML backup exporter matching `vault/VaultHtmlExporter.java`.
public enum VaultHtmlExporter {
    public static func export(entries: [VaultEntry]) -> String {
        var html = "<html><head><title>Aegis Authenticator export</title></head><body>"
        html += "<h1>Aegis Authenticator export</h1>"
        html += "<table><tr>"
        html += "<th>Issuer</th><th>Name</th><th>Type</th><th>QR Code</th><th>UUID</th>"
        html += "<th>Note</th><th>Favorite</th><th>Algo</th><th>Digits</th><th>Secret</th>"
        html += "<th>Counter</th><th>PIN</th></tr>"

        for entry in entries {
            let info = entry.info
            let gaInfo = GoogleAuthInfo(info: info, accountName: entry.name, issuer: entry.issuer)
            let uriStr = (try? gaInfo.getUri().absoluteString) ?? ""
            html += "<tr>"
            html += row(entry.issuer)
            html += row(entry.name)
            html += row(info.displayType)
            html += qrRow(uriStr)
            html += row(entry.id.uuidString.lowercased())
            html += row(entry.note)
            html += row(entry.isFavorite ? "true" : "false")
            html += row(info.algorithm)
            html += row(String(info.digits))
            if info is MotpInfo {
                html += row(Hex.encode(info.secret))
            } else {
                html += row(Base32.encode(info.secret))
            }
            if let hotp = info as? HotpInfo {
                html += row(String(hotp.counter))
            } else {
                html += row("-")
            }
            if let yandex = info as? YandexInfo {
                html += row(yandex.pin ?? "-")
            } else if let motp = info as? MotpInfo {
                html += row(motp.pin ?? "-")
            } else {
                html += row("-")
            }
            html += "</tr>"
        }

        html += "</table></body>"
        html += "<style>table,td,th{border:1px solid #000;border-collapse:collapse;text-align:center}td:not(.qr),th{padding:1em}</style>"
        html += "</html>"
        return html
    }

    private static func row(_ text: String) -> String {
        "<td>\(escapeHtml(text))</td>"
    }

    private static func qrRow(_ payload: String) -> String {
        let base64 = QRCodeGenerator.pngBase64(from: payload, size: 256) ?? ""
        return "<td class='qr'><img src=\"data:image/png;base64,\(base64)\"/></td>"
    }

    public static func escapeHtml(_ text: String) -> String {
        var out = ""
        for ch in text {
            switch ch {
            case "&": out += "&amp;"
            case "<": out += "&lt;"
            case ">": out += "&gt;"
            case "\"": out += "&quot;"
            case "'": out += "&#39;"
            default: out.append(ch)
            }
        }
        return out
    }
}

/// CoreImage-based QR code generator/detector helper (matches `helpers/QrCodeHelper.java` & `QrCodeAnalyzer.java`).
public enum QRCodeGenerator {
    private static let context = CIContext()

    public static func makeCIImage(from string: String) -> CIImage? {
        let data = Data(string.utf8)
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        return filter.outputImage
    }

    public static func makeUIImage(from string: String, scale: CGFloat = 10) -> UIImage? {
        guard let ciImage = makeCIImage(from: string) else { return nil }
        let transform = CGAffineTransform(scaleX: scale, y: scale)
        let scaled = ciImage.transformed(by: transform)
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }

    public static func pngBase64(from string: String, size: CGFloat = 256) -> String? {
        guard let image = makeUIImage(from: string, scale: max(1, size / 25)) else { return nil }
        let renderer = UIGraphicsImageRenderer(size: CGSize(width: size, height: size))
        let finalImage = renderer.image { ctx in
            UIColor.white.setFill()
            ctx.fill(CGRect(x: 0, y: 0, width: size, height: size))
            image.draw(in: CGRect(x: 8, y: 8, width: size - 16, height: size - 16))
        }
        return finalImage.pngData()?.base64EncodedString()
    }

    public static func decode(image: UIImage) -> [String] {
        guard let ciImage = CIImage(image: image) else { return [] }
        let detector = CIDetector(
            ofType: CIDetectorTypeQRCode,
            context: context,
            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
        )
        let features = detector?.features(in: ciImage) ?? []
        return features.compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    }
}

/// Versioned backup manager matching `vault/VaultBackupManager.java`.
public final class VaultBackupManager {
    public static let filenamePrefix = "aegis-backup"
    public static let filenameSingle = "aegis-backup.json"

    private static let dateFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyyMMdd-HHmmss"
        df.timeZone = TimeZone.current
        return df
    }()

    public struct FileInfo: Equatable {
        public let filename: String
        public let fileExtension: String
        public let date: Date

        public init(filename: String, fileExtension: String = "json", date: Date = Date()) {
            self.filename = filename
            self.fileExtension = fileExtension
            self.date = date
        }

        public var fullName: String {
            "\(filename)-\(VaultBackupManager.formatDate(date)).\(fileExtension)"
        }

        public static func parseFilename(_ name: String?) throws -> FileInfo {
            guard let name = name else {
                throw VaultRepositoryError.invalidBackupFilename("nil")
            }
            let ext = ".json"
            guard name.hasSuffix(ext) else {
                throw VaultRepositoryError.invalidBackupFilename(name)
            }
            let stem = String(name.dropLast(ext.count))
            let parts = stem.components(separatedBy: "-")
            guard parts.count >= 3 else {
                throw VaultRepositoryError.invalidBackupFilename(name)
            }
            let prefix = parts.dropLast(2).joined(separator: "-")
            guard prefix == filenamePrefix else {
                throw VaultRepositoryError.invalidBackupFilename(prefix)
            }
            let datePart = parts[parts.count - 2] + "-" + parts[parts.count - 1]
            guard datePart.count == 15, let date = strictParseDate(datePart) else {
                throw VaultRepositoryError.invalidBackupFilename(name)
            }
            return FileInfo(filename: prefix, date: date)
        }
    }

    private static func formatDate(_ date: Date) -> String {
        dateFormatter.string(from: date)
    }

    private static func strictParseDate(_ text: String) -> Date? {
        guard let date = dateFormatter.date(from: text) else { return nil }
        // Verify round-trip exact match (mirrors Aegis StrictDateFormat)
        let formatted = dateFormatter.string(from: date)
        guard formatted == text else { return nil }
        return date
    }

    public init() {}

    /// Writes a backup to `directory` using either single-backup overwrite or timestamped multi-backup with pruning.
    @discardableResult
    public func createBackup(
        vaultData: Data,
        strategy: BackupsVersioningStrategy,
        directory: URL,
        versionsToKeep: Int = 5,
        date: Date = Date()
    ) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        switch strategy {
        case .undefined:
            throw VaultRepositoryError.invalidVersioningStrategy
        case .singleBackup:
            let dest = directory.appendingPathComponent(Self.filenameSingle)
            try vaultData.write(to: dest, options: .atomic)
            return dest
        case .multipleBackups:
            let fileInfo = FileInfo(filename: Self.filenamePrefix, date: date)
            let fileName = fileInfo.fullName
            let dest = directory.appendingPathComponent(fileName)
            if FileManager.default.fileExists(atPath: dest.path) {
                throw VaultRepositoryError.backupAlreadyExists(fileName)
            }
            try vaultData.write(to: dest, options: .atomic)
            if versionsToKeep > 0 {
                try enforceVersioning(directory: directory, versionsToKeep: versionsToKeep)
            }
            return dest
        }
    }

    public func enforceVersioning(directory: URL, versionsToKeep: Int) throws {
        guard versionsToKeep > 0 else { return }
        let contents = try FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: nil
        )
        var backups: [(URL, FileInfo)] = []
        for url in contents {
            if let info = try? FileInfo.parseFilename(url.lastPathComponent) {
                backups.append((url, info))
            }
        }
        backups.sort { $0.1.date < $1.1.date }
        if backups.count > versionsToKeep {
            let toDelete = backups.prefix(backups.count - versionsToKeep)
            for (url, _) in toDelete {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    public func listBackups(in directory: URL) -> [URL] {
        guard let contents = try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) else {
            return []
        }
        return contents
            .filter { (try? FileInfo.parseFilename($0.lastPathComponent)) != nil }
            .sorted { $0.lastPathComponent > $1.lastPathComponent }
    }
}

/// Audit log event types matching `EventType.java`.
public enum AuditLogEventType: String, Codable, CaseIterable {
    case vaultUnlocked = "VAULT_UNLOCKED"
    case vaultBackupCreated = "VAULT_BACKUP_CREATED"
    case vaultAndroidBackupCreated = "VAULT_ANDROID_BACKUP_CREATED"
    case vaultExported = "VAULT_EXPORTED"
    case entryShared = "ENTRY_SHARED"
    case vaultUnlockFailedPassword = "VAULT_UNLOCK_FAILED_PASSWORD"
    case vaultUnlockFailedBiometrics = "VAULT_UNLOCK_FAILED_BIOMETRICS"

    public var title: String {
        switch self {
        case .vaultUnlocked: return "Vault unlocked"
        case .vaultBackupCreated: return "Backup created"
        case .vaultAndroidBackupCreated: return "Device backup created"
        case .vaultExported: return "Vault exported"
        case .entryShared: return "Entry shared"
        case .vaultUnlockFailedPassword: return "Failed unlock attempt (password)"
        case .vaultUnlockFailedBiometrics: return "Failed unlock attempt (biometrics)"
        }
    }
}

/// Audit log entry matching `database/AuditLogEntry.java`.
public struct AuditLogEntry: Identifiable, Codable, Equatable {
    public let id: Int64
    public let eventType: AuditLogEventType
    public let reference: String?
    public let timestamp: Int64

    public init(id: Int64 = 0, eventType: AuditLogEventType, reference: String? = nil, timestamp: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) {
        self.id = id
        self.eventType = eventType
        self.reference = reference
        self.timestamp = timestamp
    }
}

/// JSON-file persisted audit log repository matching `database/AuditLogRepository.java`.
public final class AuditLogRepository {
    private let storageURL: URL
    private var entries: [AuditLogEntry] = []
    private var nextId: Int64 = 1
    private let lock = NSLock()

    public init(storageURL: URL) {
        self.storageURL = storageURL
        load()
    }

    public func getAllEntries() -> [AuditLogEntry] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }

    public func addEvent(_ eventType: AuditLogEventType, reference: String? = nil) {
        lock.lock()
        let entry = AuditLogEntry(id: nextId, eventType: eventType, reference: reference)
        nextId += 1
        entries.append(entry)
        saveLocked()
        lock.unlock()
    }

    public func addVaultUnlockedEvent() { addEvent(.vaultUnlocked) }
    public func addBackupCreatedEvent() { addEvent(.vaultBackupCreated) }
    public func addVaultExportedEvent() { addEvent(.vaultExported) }
    public func addEntrySharedEvent(_ reference: String) { addEvent(.entryShared, reference: reference) }
    public func addVaultUnlockFailedPasswordEvent() { addEvent(.vaultUnlockFailedPassword) }
    public func addVaultUnlockFailedBiometricsEvent() { addEvent(.vaultUnlockFailedBiometrics) }

    public func clear() {
        lock.lock()
        entries.removeAll()
        nextId = 1
        saveLocked()
        lock.unlock()
    }

    private func load() {
        guard let data = try? Data(contentsOf: storageURL),
              let decoded = try? JSONDecoder().decode([AuditLogEntry].self, from: data) else {
            return
        }
        entries = decoded
        nextId = (decoded.map { $0.id }.max() ?? 0) + 1
    }

    private func saveLocked() {
        guard let data = try? JSONEncoder().encode(entries) else { return }
        let dir = storageURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? data.write(to: storageURL, options: .atomic)
    }
}
