// SPDX-License-Identifier: GPL-3.0-only
//
// VaultTransferAndShare.swift
// AegisCore
//
// Multi-entry transfer payloads, share formatting, QR image batch builders,
// and offline backup verification helpers.

import Foundation
import UIKit

/// Generates transferable share payloads for single entries or batches of entries.
public enum VaultShareBuilder {
    public struct ShareBundle: Equatable {
        public let title: String
        public let uriStrings: [String]
        public let htmlContent: String
        public let entryCount: Int

        public init(title: String, uriStrings: [String], htmlContent: String, entryCount: Int) {
            self.title = title
            self.uriStrings = uriStrings
            self.htmlContent = htmlContent
            self.entryCount = entryCount
        }
    }

    public static func buildShareBundle(for entries: [VaultEntry], groups: [VaultGroup] = []) -> ShareBundle {
        if entries.count == 1, let entry = entries.first {
            let ga = GoogleAuthInfo(info: entry.info, accountName: entry.name, issuer: entry.issuer)
            let uriStr = (try? ga.getUri().absoluteString) ?? ""
            let title = entry.issuer.isEmpty ? (entry.name.isEmpty ? "Aegis Token" : entry.name) : entry.issuer
            return ShareBundle(
                title: title,
                uriStrings: uriStr.isEmpty ? [] : [uriStr],
                htmlContent: VaultHtmlExporter.export(entries: [entry]),
                entryCount: 1
            )
        }
        let uriStrings = entries.compactMap { entry -> String? in
            let ga = GoogleAuthInfo(info: entry.info, accountName: entry.name, issuer: entry.issuer)
            return try? ga.getUri().absoluteString
        }
        return ShareBundle(
            title: "Aegis Export (\(entries.count) tokens)",
            uriStrings: uriStrings,
            htmlContent: RichHtmlExportBuilder.build(entries: entries, groups: groups, includeQrCodes: false),
            entryCount: entries.count
        )
    }

    /// Builds individual QR images for each entry in a batch (returns `(entryTitle, UIImage)` pairs).
    public static func buildQRImages(for entries: [VaultEntry], size: CGFloat = 256) -> [(title: String, image: UIImage)] {
        var results: [(String, UIImage)] = []
        for entry in entries {
            let ga = GoogleAuthInfo(info: entry.info, accountName: entry.name, issuer: entry.issuer)
            guard let uri = try? ga.getUri().absoluteString,
                  let img = QRCodeGenerator.makeUIImage(from: uri, scale: max(4, size / 25)) else {
                continue
            }
            let title = entry.issuer.isEmpty ? entry.name : entry.issuer
            results.append((title, img))
        }
        return results
    }

    /// Generates paginated Google Authenticator migration QR images alongside their URIs.
    public static func buildMigrationQRPages(for entries: [VaultEntry], size: CGFloat = 256) -> [(pageLabel: String, uri: String, image: UIImage)] {
        let pages = MigrationBatchPager.buildPages(entries: entries)
        var results: [(String, String, UIImage)] = []
        for page in pages {
            guard let uri = try? page.export.getUri().absoluteString,
                  let img = QRCodeGenerator.makeUIImage(from: uri, scale: max(4, size / 25)) else {
                continue
            }
            results.append((page.label, uri, img))
        }
        return results
    }
}

/// Represents a parsed cache of entries for quick lookup & transfer verification.
public final class VaultLookupIndex {
    private var byID: [UUID: VaultEntry] = [:]
    private var byIssuerLower: [String: [VaultEntry]] = [:]
    private var bySecretBase32: [String: [VaultEntry]] = [:]

    public init(entries: [VaultEntry] = []) {
        rebuild(from: entries)
    }

    public func rebuild(from entries: [VaultEntry]) {
        byID.removeAll()
        byIssuerLower.removeAll()
        bySecretBase32.removeAll()

        for entry in entries {
            byID[entry.id] = entry
            byIssuerLower[entry.issuer.lowercased(), default: []].append(entry)
            bySecretBase32[Base32.encode(entry.info.secret), default: []].append(entry)
        }
    }

    public func entry(for id: UUID) -> VaultEntry? {
        byID[id]
    }

    public func entries(forIssuer issuer: String) -> [VaultEntry] {
        byIssuerLower[issuer.lowercased()] ?? []
    }

    public func entries(withSecret secret: Data) -> [VaultEntry] {
        bySecretBase32[Base32.encode(secret)] ?? []
    }

    public func containsDuplicateSecret(_ secret: Data) -> Bool {
        (bySecretBase32[Base32.encode(secret)]?.count ?? 0) > 1
    }

    public var totalIndexed: Int { byID.count }
}

/// Reads and verifies transfer URIs from text files or pasted strings.
public enum TransferUriBatchParser {
    public struct ParseSummary: Equatable {
        public let entries: [VaultEntry]
        public let errors: [String]
        public let migrationBatchesCompleted: Int

        public var successCount: Int { entries.count }
    }

    public static func parse(text: String) -> ParseSummary {
        let assembler = MigrationBatchAssembler()
        var entries: [VaultEntry] = []
        var errors: [String] = []
        var completedBatches = Set<Int32>()

        let lines = text.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        for line in lines {
            switch DeepLinkRouter.route(line) {
            case .otpAuth(let info):
                entries.append(VaultEntry(googleAuthInfo: info))
            case .migrationExport(let export):
                let status = assembler.add(export)
                if status.complete {
                    completedBatches.insert(export.batchId)
                    let assembled = assembler.assembledEntries(batchID: export.batchId)
                    entries.append(contentsOf: assembled.map { VaultEntry(googleAuthInfo: $0) })
                }
            case .unsupported(let reason):
                errors.append("\(reason): \(line.prefix(60))")
            }
        }

        return ParseSummary(
            entries: entries,
            errors: errors,
            migrationBatchesCompleted: completedBatches.count
        )
    }
}

/// Manages staggered Google Authenticator migration batch pagination state.
public final class MigrationExportSession {
    public private(set) var pages: [MigrationBatchPager.PairPage] = []
    public private(set) var currentIndex: Int = 0
    public var batchID: Int32

    public init(batchID: Int32 = Int32.random(in: 1...Int32.max)) {
        self.batchID = batchID
    }

    public func configure(entries: [VaultEntry]) {
        self.pages = MigrationBatchPager.buildPages(entries: entries, batchId: batchID)
        self.currentIndex = 0
    }

    public var currentPage: MigrationBatchPager.PairPage? {
        guard currentIndex >= 0 && currentIndex < pages.count else { return nil }
        return pages[currentIndex]
    }

    public var canGoNext: Bool {
        currentIndex + 1 < pages.count
    }

    public var canGoPrevious: Bool {
        currentIndex > 0
    }

    @discardableResult
    public func next() -> MigrationBatchPager.PairPage? {
        guard canGoNext else { return currentPage }
        currentIndex += 1
        return currentPage
    }

    @discardableResult
    public func previous() -> MigrationBatchPager.PairPage? {
        guard canGoPrevious else { return currentPage }
        currentIndex -= 1
        return currentPage
    }

    public var currentURI: URL? {
        try? currentPage?.export.getUri()
    }
}
