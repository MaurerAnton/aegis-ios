// SPDX-License-Identifier: GPL-3.0-only
//
// VaultQueryAndTransfer.swift
// AegisCore
//
// Faithful port of Aegis advanced vault capabilities:
// - Comparators: AccountNameComparator, FavoriteComparator, IssuerNameComparator, LastUsedComparator, UsageCountComparator
// - EntryQueryEngine: multi-field search, group filter with placeholder types, comparator chaining
// - VaultTransferService: deep link parser, Google Auth migration batching (max 10 per QR), share payloads
// - DuplicateDetector: find & merge duplicate entries safely
// - PanicTriggerService: emergency wipe of vault, backups, keychain, and audit log
// - TimeSyncMonitor: NTP clock drift check matching Aegis `dialog_time_sync.xml`

import Foundation
import UIKit

/// Group filter sentinel placeholder types matching `GroupPlaceholderType.java`.
public enum GroupPlaceholderType: String, Equatable, CaseIterable {
    case all = "__ALL__"
    case ungrouped = "__NO_GROUP__"
}

/// Comparators matching `helpers/comparators/*.java`.
public enum AegisComparators {
    public static func accountNameAscending(_ a: VaultEntry, _ b: VaultEntry) -> Bool {
        let cmp = a.name.localizedCaseInsensitiveCompare(b.name)
        if cmp != .orderedSame { return cmp == .orderedAscending }
        return a.id.uuidString < b.id.uuidString
    }

    public static func accountNameDescending(_ a: VaultEntry, _ b: VaultEntry) -> Bool {
        let cmp = a.name.localizedCaseInsensitiveCompare(b.name)
        if cmp != .orderedSame { return cmp == .orderedDescending }
        return a.id.uuidString < b.id.uuidString
    }

    public static func issuerNameAscending(_ a: VaultEntry, _ b: VaultEntry) -> Bool {
        let cmp = a.issuer.localizedCaseInsensitiveCompare(b.issuer)
        if cmp != .orderedSame { return cmp == .orderedAscending }
        return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
    }

    public static func issuerNameDescending(_ a: VaultEntry, _ b: VaultEntry) -> Bool {
        let cmp = a.issuer.localizedCaseInsensitiveCompare(b.issuer)
        if cmp != .orderedSame { return cmp == .orderedDescending }
        return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
    }

    public static func favoriteFirst(_ a: VaultEntry, _ b: VaultEntry) -> Bool {
        if a.isFavorite != b.isFavorite {
            return a.isFavorite && !b.isFavorite
        }
        return issuerNameAscending(a, b)
    }

    public static func usageCountDescending(_ a: VaultEntry, _ b: VaultEntry, counts: [UUID: Int]) -> Bool {
        let ca = counts[a.id] ?? a.usageCount
        let cb = counts[b.id] ?? b.usageCount
        if ca != cb { return ca > cb }
        return issuerNameAscending(a, b)
    }

    public static func lastUsedDescending(_ a: VaultEntry, _ b: VaultEntry, timestamps: [UUID: Int64]) -> Bool {
        let ta = timestamps[a.id] ?? a.lastUsedTimestamp
        let tb = timestamps[b.id] ?? b.lastUsedTimestamp
        if ta != tb { return ta > tb }
        return issuerNameAscending(a, b)
    }
}

/// Query configuration for searching and sorting vault entries.
public struct EntryQuery: Equatable {
    public var searchText: String
    public var selectedGroupIDs: Set<UUID>
    public var includeUngrouped: Bool
    public var includeFavoritesOnly: Bool
    public var searchInIssuer: Bool
    public var searchInName: Bool
    public var searchInNote: Bool
    public var searchInGroups: Bool
    public var sortCategory: SortCategory

    public init(
        searchText: String = "",
        selectedGroupIDs: Set<UUID> = [],
        includeUngrouped: Bool = false,
        includeFavoritesOnly: Bool = false,
        searchInIssuer: Bool = true,
        searchInName: Bool = true,
        searchInNote: Bool = false,
        searchInGroups: Bool = false,
        sortCategory: SortCategory = .custom
    ) {
        self.searchText = searchText
        self.selectedGroupIDs = selectedGroupIDs
        self.includeUngrouped = includeUngrouped
        self.includeFavoritesOnly = includeFavoritesOnly
        self.searchInIssuer = searchInIssuer
        self.searchInName = searchInName
        self.searchInNote = searchInNote
        self.searchInGroups = searchInGroups
        self.sortCategory = sortCategory
    }
}

/// High-level query engine supporting multi-term AND search, group filtering, and sorting.
public enum EntryQueryEngine {
    public static func execute(
        entries: [VaultEntry],
        groups: [VaultGroup],
        query: EntryQuery,
        usageCounts: [UUID: Int] = [:],
        lastUsedTimestamps: [UUID: Int64] = [:]
    ) -> [VaultEntry] {
        let groupNamesByID: [UUID: String] = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0.name.lowercased()) })
        var result = entries

        if query.includeFavoritesOnly {
            result = result.filter { $0.isFavorite }
        }

        if !query.selectedGroupIDs.isEmpty {
            result = result.filter { entry in
                if !entry.groups.isDisjoint(with: query.selectedGroupIDs) {
                    return true
                }
                if query.includeUngrouped && entry.groups.isEmpty {
                    return true
                }
                return false
            }
        }

        let trimmed = query.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !trimmed.isEmpty {
            let terms = trimmed.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            result = result.filter { entry in
                var haystackParts: [String] = []
                if query.searchInIssuer { haystackParts.append(entry.issuer.lowercased()) }
                if query.searchInName { haystackParts.append(entry.name.lowercased()) }
                if query.searchInNote { haystackParts.append(entry.note.lowercased()) }
                if query.searchInGroups {
                    for gid in entry.groups {
                        if let name = groupNamesByID[gid] {
                            haystackParts.append(name)
                        }
                    }
                }
                let combined = haystackParts.joined(separator: "\n")
                return terms.allSatisfy { combined.contains($0) }
            }
        }

        switch query.sortCategory {
        case .custom:
            break
        case .account:
            result.sort { AegisComparators.accountNameAscending($0, $1) }
        case .accountReversed:
            result.sort { AegisComparators.accountNameDescending($0, $1) }
        case .issuer:
            result.sort { AegisComparators.issuerNameAscending($0, $1) }
        case .issuerReversed:
            result.sort { AegisComparators.issuerNameDescending($0, $1) }
        case .usageCount:
            result.sort { AegisComparators.usageCountDescending($0, $1, counts: usageCounts) }
        case .lastUsed:
            result.sort { AegisComparators.lastUsedDescending($0, $1, timestamps: lastUsedTimestamps) }
        }

        return result
    }
}

/// Transfer payload representation for sharing an entry (`ShareEntryActivity` / `TransferEntriesActivity`).
public struct TransferPayload: Equatable {
    public let entry: VaultEntry
    public let otpauthURI: URL
    public let htmlSnippet: String

    public init(entry: VaultEntry) throws {
        self.entry = entry
        let info = GoogleAuthInfo(info: entry.info, accountName: entry.name, issuer: entry.issuer)
        self.otpauthURI = try info.getUri()
        let singleHtml = VaultHtmlExporter.export(entries: [entry])
        self.htmlSnippet = singleHtml
    }

    public func qrImage(size: CGFloat = 280) -> UIImage? {
        QRCodeGenerator.makeUIImage(from: otpauthURI.absoluteString, scale: max(4, size / 25))
    }
}

/// Batches vault entries into Google Authenticator migration payloads (10 entries per QR code by default).
public enum MigrationBatchBuilder {
    public static let defaultBatchSize = 10

    public static func buildExports(for entries: [VaultEntry], maxPerBatch: Int = defaultBatchSize) -> [GoogleAuthInfo.Export] {
        guard !entries.isEmpty else { return [] }
        let batchSize = max(1, maxPerBatch)
        let batchId = Int32.random(in: 1...Int32.max)
        var exports: [GoogleAuthInfo.Export] = []
        var index = 0
        while index < entries.count {
            let chunk = Array(entries[index..<min(index + batchSize, entries.count)])
            let infos = chunk.map { GoogleAuthInfo(info: $0.info, accountName: $0.name, issuer: $0.issuer) }
            let export = GoogleAuthInfo.Export(
                entries: infos,
                batchId: batchId,
                batchIndex: Int32(exports.count),
                batchSize: Int32((entries.count + batchSize - 1) / batchSize)
            )
            exports.append(export)
            index += batchSize
        }
        return exports
    }
}

/// Parses incoming URLs & scanned strings (deep links, QR codes, migration payloads).
public enum DeepLinkRouter {
    public enum Outcome: Equatable {
        case otpAuth(GoogleAuthInfo)
        case migrationExport(GoogleAuthInfo.Export)
        case unsupported(String)
    }

    public static func route(_ raw: String) -> Outcome {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if lower.hasPrefix("otpauth-migration://") {
            if let export = try? GoogleAuthInfo.parseExportUri(trimmed) {
                return .migrationExport(export)
            }
            return .unsupported("Malformed migration URI")
        }
        if lower.hasPrefix("otpauth://") || lower.hasPrefix("motp://") {
            if let info = try? GoogleAuthInfo.parseUri(trimmed) {
                return .otpAuth(info)
            }
            return .unsupported("Malformed OTP URI")
        }
        return .unsupported("Unsupported URL scheme")
    }
}

/// Duplicate entry detection and merge plan.
public struct DuplicateGroup: Identifiable, Equatable {
    public let id: String
    public let primary: VaultEntry
    public let duplicates: [VaultEntry]

    public init(primary: VaultEntry, duplicates: [VaultEntry]) {
        self.id = primary.id.uuidString
        self.primary = primary
        self.duplicates = duplicates
    }
}

public enum DuplicateDetector {
    /// Finds entries sharing identical issuer, account name, and secret bytes.
    public static func findDuplicates(in entries: [VaultEntry]) -> [DuplicateGroup] {
        var buckets: [String: [VaultEntry]] = [:]
        for entry in entries {
            let key = [
                entry.issuer.lowercased(),
                entry.name.lowercased(),
                Base32.encode(entry.info.secret),
                entry.info.typeId
            ].joined(separator: "|")
            buckets[key, default: []].append(entry)
        }
        return buckets.values
            .filter { $0.count > 1 }
            .map { list in
                DuplicateGroup(primary: list[0], duplicates: Array(list.dropFirst()))
            }
            .sorted { $0.primary.issuer.localizedCaseInsensitiveCompare($1.primary.issuer) == .orderedAscending }
    }

    /// Merges duplicates into the primary entry (combining groups, notes, favorites) and removes copies.
    @discardableResult
    public static func merge(group: DuplicateGroup, in repository: VaultRepository) -> VaultEntry? {
        let primary = group.primary
        for dup in group.duplicates {
            for gid in dup.groups {
                primary.addGroup(gid)
            }
            if primary.note.isEmpty && !dup.note.isEmpty {
                primary.note = dup.note
            }
            primary.isFavorite = primary.isFavorite || dup.isFavorite
            if primary.icon == nil && dup.icon != nil {
                primary.icon = dup.icon
            }
        }
        _ = try? repository.replaceEntry(primary)
        for dup in group.duplicates {
            _ = try? repository.removeEntry(dup)
        }
        return primary
    }
}

/// Emergency panic wipe service matching Aegis `PanicResponderActivity`:
/// wipes encrypted vault file, local backups, biometric wrap keys, and audit log.
public enum PanicTriggerService {
    @discardableResult
    public static func executeWipe(baseDirectory: URL) -> Bool {
        var allRemoved = true
        let vaultURL = baseDirectory.appendingPathComponent(VaultRepository.filename)
        if FileManager.default.fileExists(atPath: vaultURL.path) {
            do {
                try Data(repeating: 0, count: max(64, (try? Data(contentsOf: vaultURL).count) ?? 64))
                    .write(to: vaultURL, options: .atomic)
                try FileManager.default.removeItem(at: vaultURL)
            } catch {
                allRemoved = false
            }
        }
        // Remove biometric stored keys
        KeychainHelper.delete(key: "biometric_wrap_key")

        // Wipe backup directory if present
        let backupsDir = baseDirectory.appendingPathComponent("AegisBackups", isDirectory: true)
        if FileManager.default.fileExists(atPath: backupsDir.path) {
            try? FileManager.default.removeItem(at: backupsDir)
        }

        // Wipe audit log
        let auditURL = baseDirectory.appendingPathComponent("audit_log.json")
        if FileManager.default.fileExists(atPath: auditURL.path) {
            try? FileManager.default.removeItem(at: auditURL)
        }
        return allRemoved
    }
}

/// Monotonic clock and time-skew monitor matching Aegis `dialog_time_sync.xml` / `TimeSync`.
public final class TimeSyncMonitor {
    public struct SyncCheckResult: Equatable {
        public let systemTime: Date
        public let uptimeSeconds: TimeInterval
        public let driftWarning: Bool
        public let message: String
    }

    private let startWallClock: Date
    private let startUptime: TimeInterval

    public init(referenceDate: Date = Date(), uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        self.startWallClock = referenceDate
        self.startUptime = uptime
    }

    /// Computes elapsed monotonic time vs wall clock time to detect manual clock jumps.
    public func evaluate(
        currentDate: Date = Date(),
        currentUptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
        thresholdSeconds: TimeInterval = 10.0
    ) -> SyncCheckResult {
        let wallDelta = currentDate.timeIntervalSince(startWallClock)
        let monoDelta = currentUptime - startUptime
        let drift = abs(wallDelta - monoDelta)
        let drifted = drift > thresholdSeconds
        let msg = drifted
            ? "Clock jump detected (\(String(format: "%.1f", drift))s). TOTP codes may be out of sync; verify device time."
            : "Device clock appears stable."
        return SyncCheckResult(
            systemTime: currentDate,
            uptimeSeconds: currentUptime,
            driftWarning: drifted,
            message: msg
        )
    }
}
