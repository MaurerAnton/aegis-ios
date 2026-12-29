// SPDX-License-Identifier: GPL-3.0-only
//
// HOTPResyncAndExport.swift
// AegisCore
//
// Advanced OTP & Vault utilities matching Aegis capabilities:
// - HOTPResyncEngine: finds matching HOTP counter from a known 6-10 digit code (look-ahead within safe bounds)
// - VaultMergeEngine: intelligently merges imported entries/groups into an existing vault with conflict tracking
// - RichHtmlExportBuilder: generates styled self-contained HTML backup with inline QR data URIs and group metadata
// - ClipboardPolicy: configures clipboard copy behavior and security options

import Foundation

/// Finds the counter for an HOTP entry given a valid user-supplied code.
public enum HOTPResyncEngine {
    public struct ResyncResult: Equatable {
        public let matchedCounter: Int64
        public let offset: Int64

        public init(matchedCounter: Int64, offset: Int64) {
            self.matchedCounter = matchedCounter
            self.offset = offset
        }
    }

    /// Searches forward from `startCounter` up to `maxLookahead` steps for `code`.
    public static func findCounter(
        code: String,
        secret: Data,
        algorithm: String = "SHA1",
        digits: Int = 6,
        startCounter: Int64 = 0,
        maxLookahead: Int64 = 1000
    ) -> ResyncResult? {
        let cleaned = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count == digits, maxLookahead > 0, startCounter >= 0 else {
            return nil
        }
        let algoName = "Hmac" + algorithm
        var counter = startCounter
        let end = startCounter + maxLookahead
        while counter <= end {
            let otp = HOTP.generateOTP(secret: secret, algorithm: algoName, digits: digits, counter: counter)
            if otp.stringValue == cleaned {
                return ResyncResult(matchedCounter: counter, offset: counter - startCounter)
            }
            counter += 1
        }
        return nil
    }

    /// Searches backward and forward around `currentCounter` within symmetric window.
    public static func resyncWindow(
        code: String,
        secret: Data,
        algorithm: String = "SHA1",
        digits: Int = 6,
        currentCounter: Int64,
        window: Int64 = 50
    ) -> ResyncResult? {
        let cleaned = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count == digits else { return nil }
        let algoName = "Hmac" + algorithm
        for offset in stride(from: -window, through: window, by: 1) {
            let candidate = currentCounter + offset
            if candidate < 0 { continue }
            let otp = HOTP.generateOTP(secret: secret, algorithm: algoName, digits: digits, counter: candidate)
            if otp.stringValue == cleaned {
                return ResyncResult(matchedCounter: candidate, offset: offset)
            }
        }
        return nil
    }
}

/// Merge conflict descriptor produced when combining two vaults.
public struct MergeConflict: Identifiable, Equatable {
    public enum Resolution: String, Equatable {
        case keepExisting
        case useImported
        case keepBoth
    }

    public let id: UUID
    public let existingEntry: VaultEntry
    public let importedEntry: VaultEntry
    public init(existingEntry: VaultEntry, importedEntry: VaultEntry) {
        self.id = existingEntry.id
        self.existingEntry = existingEntry
        self.importedEntry = importedEntry
    }

    public static func == (lhs: MergeConflict, rhs: MergeConflict) -> Bool {
        lhs.id == rhs.id && lhs.existingEntry.equivalates(rhs.existingEntry) && lhs.importedEntry.equivalates(rhs.importedEntry)
    }
}

/// Outcome summary from merging an imported backup into an existing vault.
public struct VaultMergeReport: Equatable {
    public let addedEntriesCount: Int
    public let mergedGroupsCount: Int
    public let skippedDuplicatesCount: Int
    public let conflicts: [MergeConflict]

    public init(addedEntriesCount: Int, mergedGroupsCount: Int, skippedDuplicatesCount: Int, conflicts: [MergeConflict]) {
        self.addedEntriesCount = addedEntriesCount
        self.mergedGroupsCount = mergedGroupsCount
        self.skippedDuplicatesCount = skippedDuplicatesCount
        self.conflicts = conflicts
    }

    public var summary: String {
        "Added \(addedEntriesCount) entries, merged \(mergedGroupsCount) groups, skipped \(skippedDuplicatesCount) duplicates, \(conflicts.count) conflicts."
    }
}

/// Safely merges a `DatabaseImporterResult` or `Vault` into an existing `VaultRepository`.
public enum VaultMergeEngine {
    public enum ConflictPolicy {
        case skipExactDuplicates
        case overwriteExisting
        case keepBoth
    }

    /// Merges `incomingVault` into `repository` according to `policy`.
    @discardableResult
    public static func merge(
        incomingVault: Vault,
        into repository: VaultRepository,
        policy: ConflictPolicy = .skipExactDuplicates
    ) throws -> VaultMergeReport {
        var added = 0
        var skipped = 0
        var conflicts: [MergeConflict] = []
        var groupRemap: [UUID: UUID] = [:]

        // First ensure all incoming groups exist in target, matching by name when possible
        for incomingGroup in incomingVault.groups.values {
            if let existing = repository.findGroupByName(incomingGroup.name) {
                groupRemap[incomingGroup.id] = existing.id
            } else if repository.findGroupByUUID(incomingGroup.id) == nil {
                let newGroup = VaultGroup(id: incomingGroup.id, name: incomingGroup.name)
                try repository.addGroup(newGroup)
                groupRemap[incomingGroup.id] = newGroup.id
            } else {
                groupRemap[incomingGroup.id] = incomingGroup.id
            }
        }

        let existingEntries = repository.getEntries()

        for incoming in incomingVault.entries.values {
            let remappedGroups = Set(incoming.groups.compactMap { groupRemap[$0] ?? $0 })

            // Exact duplicate check (same issuer, name, secret, type)
            if let match = existingEntries.first(where: { existing in
                existing.issuer.lowercased() == incoming.issuer.lowercased()
                    && existing.name.lowercased() == incoming.name.lowercased()
                    && existing.info.secret == incoming.info.secret
                    && existing.info.typeId == incoming.info.typeId
            }) {
                switch policy {
                case .skipExactDuplicates:
                    skipped += 1
                    continue
                case .overwriteExisting:
                    let updated = VaultEntry(id: match.id, info: incoming.info, name: incoming.name, issuer: incoming.issuer)
                    updated.note = incoming.note
                    updated.icon = incoming.icon
                    updated.isFavorite = match.isFavorite || incoming.isFavorite
                    updated.groups = match.groups.union(remappedGroups)
                    updated.usageCount = max(match.usageCount, incoming.usageCount)
                    updated.lastUsedTimestamp = max(match.lastUsedTimestamp, incoming.lastUsedTimestamp)
                    try repository.replaceEntry(updated)
                    added += 1
                    continue
                case .keepBoth:
                    conflicts.append(MergeConflict(existingEntry: match, importedEntry: incoming))
                }
            }

            // Check UUID collision with a different entry
            let finalID: UUID
            if repository.hasEntryByUUID(incoming.id) {
                finalID = UUID()
            } else {
                finalID = incoming.id
            }
            let copy = VaultEntry(id: finalID, info: incoming.info, name: incoming.name, issuer: incoming.issuer)
            copy.note = incoming.note
            copy.icon = incoming.icon
            copy.isFavorite = incoming.isFavorite
            copy.groups = remappedGroups
            copy.usageCount = incoming.usageCount
            copy.lastUsedTimestamp = incoming.lastUsedTimestamp
            repository.addEntry(copy)
            added += 1
        }

        return VaultMergeReport(
            addedEntriesCount: added,
            mergedGroupsCount: groupRemap.count,
            skippedDuplicatesCount: skipped,
            conflicts: conflicts
        )
    }
}

/// Generates a rich, styled, completely offline HTML backup document with embedded QR codes.
public enum RichHtmlExportBuilder {
    public static func build(
        entries: [VaultEntry],
        groups: [VaultGroup],
        generatedAt: Date = Date(),
        includeQrCodes: Bool = true
    ) -> String {
        let groupLookup = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0.name) })
        let dateFormatter = ISO8601DateFormatter()
        let timestamp = dateFormatter.string(from: generatedAt)

        var html = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Aegis Authenticator Backup Export</title>
        <style>
        :root { --navy: #0e1b33; --gold: #f5b834; --bg: #f6f8fb; --card: #ffffff; --text: #1a2334; --muted: #5c6b82; }
        * { box-sizing: border-box; }
        body { margin: 0; padding: 24px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
        header { background: var(--navy); color: #fff; padding: 20px 24px; border-radius: 14px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }
        header h1 { margin: 0; font-size: 22px; }
        header .badge { background: var(--gold); color: var(--navy); font-weight: 700; padding: 4px 10px; border-radius: 999px; font-size: 12px; }
        .meta { color: var(--muted); font-size: 13px; margin-bottom: 18px; }
        .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 16px; }
        .card { background: var(--card); border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.05); display: flex; gap: 14px; align-items: flex-start; }
        .card img { width: 112px; height: 112px; border: 1px solid #e2e8f0; border-radius: 8px; background: #fff; flex-shrink: 0; }
        .card-body { flex: 1; min-width: 0; }
        .issuer { font-size: 16px; font-weight: 700; margin: 0 0 2px; }
        .account { font-size: 13px; color: var(--muted); margin: 0 0 8px; word-break: break-word; }
        .pill { display: inline-block; background: #eef2f7; color: var(--navy); font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; margin-right: 4px; margin-bottom: 4px; }
        .secret { font-family: ui-monospace, Menlo, monospace; font-size: 12px; background: #f1f5f9; padding: 6px 8px; border-radius: 6px; word-break: break-all; margin-top: 6px; }
        .note { font-size: 12px; color: var(--muted); margin-top: 6px; }
        footer { margin-top: 24px; text-align: center; font-size: 12px; color: var(--muted); }
        </style>
        </head>
        <body>
        <header>
          <h1>Aegis Authenticator Export</h1>
          <span class="badge">\(entries.count) token\(entries.count == 1 ? "" : "s")</span>
        </header>
        <div class="meta">Exported at \(timestamp) &bull; \(groups.count) group\(groups.count == 1 ? "" : "s") &bull; GPL-3.0-only</div>
        <div class="grid">
        """

        for entry in entries {
            let info = entry.info
            let ga = GoogleAuthInfo(info: info, accountName: entry.name, issuer: entry.issuer)
            let uriString = (try? ga.getUri().absoluteString) ?? ""
            let secretEncoded = (info is MotpInfo) ? Hex.encode(info.secret) : Base32.encode(info.secret)
            let groupNames = entry.groups.compactMap { groupLookup[$0] }.sorted()

            html += "<div class='card'>"
            if includeQrCodes, let qrBase64 = QRCodeGenerator.pngBase64(from: uriString, size: 224) {
                html += "<img src=\"data:image/png;base64,\(qrBase64)\" alt=\"QR Code\" />"
            }
            html += "<div class='card-body'>"
            html += "<p class='issuer'>\(VaultHtmlExporter.escapeHtml(entry.issuer.isEmpty ? entry.name : entry.issuer))</p>"
            if !entry.name.isEmpty && entry.name != entry.issuer {
                html += "<p class='account'>\(VaultHtmlExporter.escapeHtml(entry.name))</p>"
            }
            html += "<div>"
            html += "<span class='pill'>\(VaultHtmlExporter.escapeHtml(info.displayType))</span>"
            html += "<span class='pill'>\(VaultHtmlExporter.escapeHtml(info.algorithm))</span>"
            html += "<span class='pill'>\(info.digits) digits</span>"
            if let totp = info as? TotpInfo {
                html += "<span class='pill'>\(totp.period)s</span>"
            } else if let hotp = info as? HotpInfo {
                html += "<span class='pill'>counter \(hotp.counter)</span>"
            }
            if entry.isFavorite {
                html += "<span class='pill'>Favorite</span>"
            }
            for gName in groupNames {
                html += "<span class='pill'>\(VaultHtmlExporter.escapeHtml(gName))</span>"
            }
            html += "</div>"
            html += "<div class='secret'>\(secretEncoded)</div>"
            if !entry.note.isEmpty {
                html += "<div class='note'>\(VaultHtmlExporter.escapeHtml(entry.note))</div>"
            }
            html += "<div class='note'>URI: \(VaultHtmlExporter.escapeHtml(uriString))</div>"
            html += "</div></div>"
        }

        html += "</div><footer>Aegis Authenticator for iOS &mdash; ported from beemdevelopment/Aegis (GPL-3.0-only)</footer></body></html>"
        return html
    }
}

/// Clipboard security policy matching Aegis `util/ClipboardUtils.java`.
public enum ClipboardPolicy {
    public static let defaultClearDelaySeconds: TimeInterval = 60

    public static func shouldCopyOnSingleTap(behavior: CopyBehavior) -> Bool {
        behavior == .singleTap
    }

    public static func shouldCopyOnDoubleTap(behavior: CopyBehavior) -> Bool {
        behavior == .doubleTap
    }

    public static func requiresConfirmationForPlaintextExport(preferences: Preferences) -> Bool {
        !preferences.isPlaintextBackupWarningDisabled
    }
}
