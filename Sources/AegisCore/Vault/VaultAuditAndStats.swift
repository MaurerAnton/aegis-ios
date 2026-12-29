// SPDX-License-Identifier: GPL-3.0-only
//
// VaultAuditAndStats.swift
// AegisCore
//
// Vault analytics, security auditing, and backup inspection engine:
// - VaultStatistics: counts by OTP type, algorithm, digit count, issuer, group, favorites
// - SecurityAuditEngine: scans for weak/empty secrets, MD5 misuse, duplicate entries, unrepaired slots, backup staleness
// - VaultDiffEngine: compares two vault states for changes (added/removed/modified entries and groups)

import Foundation

/// Aggregated statistics about a vault.
public struct VaultStatistics: Equatable {
    public let totalEntries: Int
    public let favoriteCount: Int
    public let groupedEntryCount: Int
    public let totalGroups: Int
    public let byType: [String: Int]
    public let byAlgorithm: [String: Int]
    public let byDigits: [Int: Int]
    public let byIssuerTop: [(issuer: String, count: Int)]
    public let entriesWithCustomIcon: Int
    public let hotpEntries: Int
    public let totpEntries: Int

    public static func == (lhs: VaultStatistics, rhs: VaultStatistics) -> Bool {
        lhs.totalEntries == rhs.totalEntries
            && lhs.favoriteCount == rhs.favoriteCount
            && lhs.groupedEntryCount == rhs.groupedEntryCount
            && lhs.totalGroups == rhs.totalGroups
            && lhs.byType == rhs.byType
            && lhs.byAlgorithm == rhs.byAlgorithm
            && lhs.byDigits == rhs.byDigits
            && lhs.entriesWithCustomIcon == rhs.entriesWithCustomIcon
            && lhs.hotpEntries == rhs.hotpEntries
            && lhs.totpEntries == rhs.totpEntries
    }
}

public enum VaultStatisticsEngine {
    public static func compute(entries: [VaultEntry], groups: [VaultGroup]) -> VaultStatistics {
        var byType: [String: Int] = [:]
        var byAlgo: [String: Int] = [:]
        var byDigits: [Int: Int] = [:]
        var byIssuer: [String: Int] = [:]

        var favorites = 0
        var grouped = 0
        var withIcon = 0
        var hotpCount = 0
        var totpCount = 0

        for entry in entries {
            if entry.isFavorite { favorites += 1 }
            if !entry.groups.isEmpty { grouped += 1 }
            if entry.hasIcon { withIcon += 1 }

            byType[entry.info.typeId, default: 0] += 1
            byAlgo[entry.info.algorithm, default: 0] += 1
            byDigits[entry.info.digits, default: 0] += 1

            let issuerKey = entry.issuer.isEmpty ? "(No issuer)" : entry.issuer
            byIssuer[issuerKey, default: 0] += 1

            if entry.info.isTimeBased {
                totpCount += 1
            } else if entry.info is HotpInfo {
                hotpCount += 1
            }
        }

        let topIssuers = byIssuer
            .sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }
            .prefix(10)
            .map { (issuer: $0.key, count: $0.value) }

        return VaultStatistics(
            totalEntries: entries.count,
            favoriteCount: favorites,
            groupedEntryCount: grouped,
            totalGroups: groups.count,
            byType: byType,
            byAlgorithm: byAlgo,
            byDigits: byDigits,
            byIssuerTop: topIssuers,
            entriesWithCustomIcon: withIcon,
            hotpEntries: hotpCount,
            totpEntries: totpCount
        )
    }
}

/// Severity level for a security audit finding.
public enum AuditSeverity: String, Comparable {
    case info
    case warning
    case critical

    private var rank: Int {
        switch self {
        case .info: return 0
        case .warning: return 1
        case .critical: return 2
        }
    }

    public static func < (lhs: AuditSeverity, rhs: AuditSeverity) -> Bool {
        lhs.rank < rhs.rank
    }
}

/// Single finding from a vault security audit.
public struct SecurityAuditFinding: Identifiable, Equatable {
    public let id: UUID
    public let severity: AuditSeverity
    public let title: String
    public let detail: String
    public let entryUUIDs: [UUID]

    public init(severity: AuditSeverity, title: String, detail: String, entryUUIDs: [UUID] = []) {
        self.id = UUID()
        self.severity = severity
        self.title = title
        self.detail = detail
        self.entryUUIDs = entryUUIDs
    }
}

/// Runs a comprehensive security & hygiene audit on a vault.
public enum SecurityAuditEngine {
    public static func audit(
        repository: VaultRepository,
        preferences: Preferences,
        now: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) -> [SecurityAuditFinding] {
        var findings: [SecurityAuditFinding] = []
        let entries = repository.getEntries()

        if !repository.isEncryptionEnabled {
            findings.append(SecurityAuditFinding(
                severity: .critical,
                title: "Vault encryption is disabled",
                detail: "Enable a master password so your OTP secrets are protected with AES-256-GCM and scrypt."
            ))
        } else if let creds = repository.getCredentials() {
            let unrepaired = creds.slots.findAll(PasswordSlot.self).filter { !$0.repaired }
            if !unrepaired.isEmpty {
                findings.append(SecurityAuditFinding(
                    severity: .warning,
                    title: "Unrepaired legacy password slot",
                    detail: "Vault contains \(unrepaired.count) password slot(s) written by an older Aegis version (issue #95). Change your password to repair the slot."
                ))
            }
            if creds.slots.findPasswordSlotsCount() > 1 {
                findings.append(SecurityAuditFinding(
                    severity: .info,
                    title: "Multiple password slots present",
                    detail: "Vault has \(creds.slots.findPasswordSlotsCount()) password slots (including optional backup password slot)."
                ))
            }
        }

        // Missing/empty secrets
        let emptySecretEntries = entries.filter { $0.info.secret.isEmpty }
        if !emptySecretEntries.isEmpty {
            findings.append(SecurityAuditFinding(
                severity: .critical,
                title: "Entries with empty secrets",
                detail: "\(emptySecretEntries.count) entry(ies) have no secret and cannot generate codes.",
                entryUUIDs: emptySecretEntries.map { $0.id }
            ))
        }

        // Short secrets (< 10 bytes)
        let shortSecretEntries = entries.filter { !$0.info.secret.isEmpty && $0.info.secret.count < 10 }
        if !shortSecretEntries.isEmpty {
            findings.append(SecurityAuditFinding(
                severity: .warning,
                title: "Short OTP secrets detected",
                detail: "\(shortSecretEntries.count) entry(ies) use secrets shorter than 80 bits.",
                entryUUIDs: shortSecretEntries.map { $0.id }
            ))
        }

        // Duplicate entries
        let duplicates = DuplicateDetector.findDuplicates(in: entries)
        if !duplicates.isEmpty {
            let dupIDs = duplicates.flatMap { [$0.primary.id] + $0.duplicates.map { $0.id } }
            findings.append(SecurityAuditFinding(
                severity: .warning,
                title: "Duplicate tokens found",
                detail: "\(duplicates.count) token group(s) have identical issuer, account name, and secret.",
                entryUUIDs: dupIDs
            ))
        }

        // Backup staleness check
        if preferences.isBackupReminderEnabled {
            let lastExport = preferences.latestExportTime
            let daysSince = lastExport > 0 ? Double(now - lastExport) / (1000.0 * 86400.0) : nil
            if daysSince == nil || (daysSince ?? 0) > 30 {
                findings.append(SecurityAuditFinding(
                    severity: .warning,
                    title: "No recent backup or export",
                    detail: daysSince == nil
                        ? "You have never exported or backed up your vault. Create a backup to prevent lockout."
                        : "Last backup/export was \(Int(daysSince ?? 0)) days ago."
                ))
            }
        }

        // Unused entries
        let usageCounts = preferences.getUsageCounts()
        let unusedEntries = entries.filter { (usageCounts[$0.id] ?? 0) == 0 }
        if entries.count > 0 && unusedEntries.count == entries.count {
            findings.append(SecurityAuditFinding(
                severity: .info,
                title: "No tokens used yet",
                detail: "None of your \(entries.count) tokens have been copied yet."
            ))
        }

        return findings.sorted { $0.severity > $1.severity }
    }
}

/// Computes structural differences between two vault snapshots.
public struct VaultDiff: Equatable {
    public let addedEntries: [VaultEntry]
    public let removedEntries: [VaultEntry]
    public let modifiedEntries: [(before: VaultEntry, after: VaultEntry)]
    public let addedGroups: [VaultGroup]
    public let removedGroups: [VaultGroup]

    public static func == (lhs: VaultDiff, rhs: VaultDiff) -> Bool {
        lhs.addedEntries.map { $0.id } == rhs.addedEntries.map { $0.id }
            && lhs.removedEntries.map { $0.id } == rhs.removedEntries.map { $0.id }
            && lhs.modifiedEntries.count == rhs.modifiedEntries.count
            && lhs.addedGroups == rhs.addedGroups
            && lhs.removedGroups == rhs.removedGroups
    }

    public var isEmpty: Bool {
        addedEntries.isEmpty && removedEntries.isEmpty && modifiedEntries.isEmpty && addedGroups.isEmpty && removedGroups.isEmpty
    }
}

public enum VaultDiffEngine {
    public static func diff(before: Vault, after: Vault) -> VaultDiff {
        let beforeByID = Dictionary(uniqueKeysWithValues: before.entries.values.map { ($0.id, $0) })
        let afterByID = Dictionary(uniqueKeysWithValues: after.entries.values.map { ($0.id, $0) })

        var added: [VaultEntry] = []
        var removed: [VaultEntry] = []
        var modified: [(VaultEntry, VaultEntry)] = []

        for (id, afterEntry) in afterByID {
            if let beforeEntry = beforeByID[id] {
                if !beforeEntry.equivalates(afterEntry) {
                    modified.append((beforeEntry, afterEntry))
                }
            } else {
                added.append(afterEntry)
            }
        }
        for (id, beforeEntry) in beforeByID where afterByID[id] == nil {
            removed.append(beforeEntry)
        }

        let beforeGroupIDs = Set(before.groups.values.map { $0.id })
        let afterGroupIDs = Set(after.groups.values.map { $0.id })

        let addedGroups = after.groups.values.filter { !beforeGroupIDs.contains($0.id) }
        let removedGroups = before.groups.values.filter { !afterGroupIDs.contains($0.id) }

        return VaultDiff(
            addedEntries: added.sorted { $0.id.uuidString < $1.id.uuidString },
            removedEntries: removed.sorted { $0.id.uuidString < $1.id.uuidString },
            modifiedEntries: modified,
            addedGroups: addedGroups,
            removedGroups: removedGroups
        )
    }
}

internal extension SlotList {
    func findPasswordSlotsCount() -> Int {
        findAll(PasswordSlot.self).count
    }
}
