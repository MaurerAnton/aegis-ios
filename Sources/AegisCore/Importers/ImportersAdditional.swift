// SPDX-License-Identifier: GPL-3.0-only
//
// ImportersAdditional.swift
// AegisCore
//
// Format sniffer with confidence scoring, detailed import report builder,
// additional Google Auth URI parsers, and batch QR export/import helpers.

import Foundation

/// Confidence-scored format detection report for incoming backup files.
public struct FormatDetectionReport: Equatable {
    public let importerID: String
    public let importerName: String
    public let confidence: Double
    public let requiresPassword: Bool
    public let fileNameHint: String?

    public init(importerID: String, importerName: String, confidence: Double, requiresPassword: Bool, fileNameHint: String? = nil) {
        self.importerID = importerID
        self.importerName = importerName
        self.confidence = confidence
        self.requiresPassword = requiresPassword
        self.fileNameHint = fileNameHint
    }
}

/// Inspects incoming backup bytes and filenames to report candidate importers ranked by confidence.
public enum BackupFormatSniffer {
    public static func detect(data: Data, fileName: String? = nil) -> [FormatDetectionReport] {
        var reports: [FormatDetectionReport] = []
        let lowerName = fileName?.lowercased() ?? ""
        let prefixText = String(data: data.prefix(512), encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let prefixBytes = [UInt8](data.prefix(32))

        // 1. Java serialized HashMap -> FreeOTP v2
        if prefixBytes.count >= 4 && prefixBytes[0] == 0xAC && prefixBytes[1] == 0xED && prefixBytes[2] == 0x00 && prefixBytes[3] == 0x05 {
            reports.append(FormatDetectionReport(importerID: "freeotp", importerName: "FreeOTP", confidence: 0.99, requiresPassword: true, fileNameHint: lowerName))
        }

        // 2. ZIP header -> Authenticator Plus or Icon Pack
        if prefixBytes.count >= 4 && prefixBytes[0] == 0x50 && prefixBytes[1] == 0x4B && (prefixBytes[2] == 0x03 || prefixBytes[2] == 0x05) {
            reports.append(FormatDetectionReport(importerID: "authenticator_plus", importerName: "Authenticator Plus", confidence: 0.92, requiresPassword: true, fileNameHint: lowerName))
        }

        // 3. SQLite header -> Google / Microsoft / Stratum DB
        let sqliteHeader = "SQLite format 3"
        if let head = String(data: data.prefix(15), encoding: .utf8), head == sqliteHeader {
            if lowerName.contains("stratum") || lowerName.contains("authenticator.db") {
                reports.append(FormatDetectionReport(importerID: "stratum", importerName: "Stratum / Authenticator Pro", confidence: 0.88, requiresPassword: false, fileNameHint: lowerName))
            } else {
                reports.append(FormatDetectionReport(importerID: "google_authenticator", importerName: "Google Authenticator (SQLite)", confidence: 0.78, requiresPassword: false, fileNameHint: lowerName))
                reports.append(FormatDetectionReport(importerID: "microsoft_authenticator", importerName: "Microsoft Authenticator (SQLite)", confidence: 0.72, requiresPassword: false, fileNameHint: lowerName))
                reports.append(FormatDetectionReport(importerID: "stratum", importerName: "Stratum / Authenticator Pro", confidence: 0.65, requiresPassword: false, fileNameHint: lowerName))
            }
        }

        // 4. Stratum magic headers
        if prefixText.hasPrefix("AUTHENTICATORPRO") {
            reports.append(FormatDetectionReport(importerID: "stratum", importerName: "Stratum / Authenticator Pro", confidence: 1.0, requiresPassword: true, fileNameHint: lowerName))
        } else if prefixText.hasPrefix("AuthenticatorPro") {
            reports.append(FormatDetectionReport(importerID: "stratum", importerName: "Stratum / Authenticator Pro (Legacy)", confidence: 1.0, requiresPassword: true, fileNameHint: lowerName))
        }

        // 5. XML SharedPreferences
        if prefixText.hasPrefix("<?xml") || prefixText.hasPrefix("<map") {
            if prefixText.contains("com.blizzard.messenger") {
                reports.append(FormatDetectionReport(importerID: "battlenet", importerName: "Battle.net Authenticator", confidence: 1.0, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("com.authy.storage.tokens") {
                reports.append(FormatDetectionReport(importerID: "authy", importerName: "Authy", confidence: 1.0, requiresPassword: prefixText.contains("encryptedSecret"), fileNameHint: lowerName))
            } else if prefixText.contains("STATIC_TOTP_CODES_LIST") {
                reports.append(FormatDetectionReport(importerID: "totp_authenticator", importerName: "TOTP Authenticator", confidence: 0.98, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("tokenOrder") || prefixText.contains("issuerExt") {
                reports.append(FormatDetectionReport(importerID: "freeotp", importerName: "FreeOTP / FreeOTP+", confidence: 0.95, requiresPassword: false, fileNameHint: lowerName))
            }
        }

        // 6. JSON structures
        if prefixText.hasPrefix("{") || prefixText.hasPrefix("[") {
            if prefixText.contains("\"servicesEncrypted\"") && prefixText.contains("\"schemaVersion\"") {
                reports.append(FormatDetectionReport(importerID: "2fas", importerName: "2FAS Authenticator", confidence: 0.99, requiresPassword: true, fileNameHint: lowerName))
            } else if prefixText.contains("\"schemaVersion\"") && prefixText.contains("\"services\"") {
                reports.append(FormatDetectionReport(importerID: "2fas", importerName: "2FAS Authenticator", confidence: 0.98, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("\"Authenticators\"") {
                reports.append(FormatDetectionReport(importerID: "stratum", importerName: "Stratum / Authenticator Pro", confidence: 0.97, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("\"otpParameters\"") || prefixText.contains("\"entry_type\"") || prefixText.contains("\"proton.authenticator\"") {
                reports.append(FormatDetectionReport(importerID: "proton", importerName: "Proton Authenticator", confidence: 0.95, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("\"salt\"") && prefixText.contains("\"content\"") {
                reports.append(FormatDetectionReport(importerID: "proton", importerName: "Proton Authenticator", confidence: 0.95, requiresPassword: true, fileNameHint: lowerName))
            } else if prefixText.contains("\"shared_secret\"") || prefixText.contains("\"accounts\"") {
                reports.append(FormatDetectionReport(importerID: "steam", importerName: "Steam", confidence: 0.95, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("\"otpGenerator\"") {
                reports.append(FormatDetectionReport(importerID: "duo", importerName: "Duo", confidence: 0.95, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("\"items\"") && prefixText.contains("\"login\"") {
                reports.append(FormatDetectionReport(importerID: "bitwarden", importerName: "Bitwarden", confidence: 0.94, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("\"tokens\"") {
                reports.append(FormatDetectionReport(importerID: "freeotp_plus", importerName: "FreeOTP+", confidence: 0.93, requiresPassword: false, fileNameHint: lowerName))
            } else if prefixText.contains("\"version\"") && prefixText.contains("\"header\"") && prefixText.contains("\"db\"") {
                let encrypted = prefixText.contains("\"slots\"") && !prefixText.contains("\"slots\" : null") && !prefixText.contains("\"slots\": null")
                reports.append(FormatDetectionReport(importerID: "aegis", importerName: "Aegis Authenticator", confidence: 1.0, requiresPassword: encrypted, fileNameHint: lowerName))
            } else if prefixText.contains("\"algorithm\"") && prefixText.contains("\"secret\"") {
                reports.append(FormatDetectionReport(importerID: "andotp", importerName: "andOTP", confidence: 0.92, requiresPassword: false, fileNameHint: lowerName))
            }
        }

        // 7. URI lists
        if prefixText.lowercased().hasPrefix("otpauth://") || prefixText.lowercased().hasPrefix("motp://") || prefixText.lowercased().hasPrefix("otpauth-migration://") {
            if prefixText.contains("codeDisplay=") {
                reports.append(FormatDetectionReport(importerID: "ente_auth", importerName: "Ente Auth", confidence: 0.99, requiresPassword: false, fileNameHint: lowerName))
            }
            reports.append(FormatDetectionReport(importerID: "google_uri", importerName: "Google Authenticator (URI list)", confidence: 0.96, requiresPassword: false, fileNameHint: lowerName))
            reports.append(FormatDetectionReport(importerID: "winauth", importerName: "WinAuth", confidence: 0.55, requiresPassword: false, fileNameHint: lowerName))
        }

        // 8. CSV Bitwarden fallback
        if prefixText.contains("login_totp") {
            reports.append(FormatDetectionReport(importerID: "bitwarden", importerName: "Bitwarden (CSV)", confidence: 0.94, requiresPassword: false, fileNameHint: lowerName))
        }

        return reports.sorted { $0.confidence > $1.confidence }
    }
}

/// Detailed structured report produced after an import run for user display.
public struct DetailedImportReport: Equatable {
    public let sourceName: String
    public let importedAt: Int64
    public let entryCount: Int
    public let groupCount: Int
    public let failures: [String]
    public let durationSeconds: Double

    public var isSuccess: Bool { entryCount > 0 || failures.isEmpty }
    public var summaryLine: String {
        "\(sourceName): \(entryCount) imported, \(groupCount) groups" + (failures.isEmpty ? "" : ", \(failures.count) failed")
    }

    public init(sourceName: String, importedAt: Int64 = Int64(Date().timeIntervalSince1970 * 1000), entryCount: Int, groupCount: Int, failures: [String], durationSeconds: Double = 0) {
        self.sourceName = sourceName
        self.importedAt = importedAt
        self.entryCount = entryCount
        self.groupCount = groupCount
        self.failures = failures
        self.durationSeconds = durationSeconds
    }
}

/// Helper to execute an import and capture timing & detailed statistics.
public enum ImportCoordinator {
    public static func runImport(
        data: Data,
        fileName: String?,
        password: String? = nil,
        isInternal: Bool = false
    ) throws -> (result: DatabaseImporterResult, report: DetailedImportReport, importer: DatabaseImporterProtocol) {
        let start = Date()
        guard let (importer, initialState) = ImporterCatalog.autoDetect(data: data, fileName: fileName, isInternal: isInternal) else {
            throw DatabaseImporterError.invalidFormat("No matching importer found for file")
        }
        var state = initialState
        if state.isEncrypted {
            guard let password = password, !password.isEmpty else {
                throw DatabaseImporterError.encryptedRequiresPassword
            }
            state = try state.decrypt(password: password)
        }
        let result = try state.convert()
        let elapsed = Date().timeIntervalSince(start)
        let report = DetailedImportReport(
            sourceName: importer.name,
            entryCount: result.entries.count,
            groupCount: result.groups.count,
            failures: result.errors.map { $0.localizedDescription },
            durationSeconds: elapsed
        )
        return (result, report, importer)
    }
}

/// Google Authenticator migration batch size helper matching Aegis's 10-entry-per-QR limit.
public enum MigrationBatchPager {
    public static let maxEntriesPerQR = 10

    public static func buildPages(entries: [VaultEntry], batchId: Int32 = 1) -> [PairPage] {
        guard !entries.isEmpty else { return [] }
        let chunks = stride(from: 0, to: entries.count, by: maxEntriesPerQR).map { start -> [VaultEntry] in
            Array(entries[start..<min(start + maxEntriesPerQR, entries.count)])
        }
        var pages: [PairPage] = []
        for (index, chunk) in chunks.enumerated() {
            let infos = chunk.map { GoogleAuthInfo(info: $0.info, accountName: $0.name, issuer: $0.issuer) }
            let export = GoogleAuthInfo.Export(entries: infos, batchId: batchId, batchIndex: Int32(index), batchSize: Int32(chunks.count))
            pages.append(PairPage(index: index, total: chunks.count, export: export))
        }
        return pages
    }

    public struct PairPage: Identifiable, Equatable {
        public let index: Int
        public let total: Int
        public let export: GoogleAuthInfo.Export
        public var id: Int { index }
        public var label: String { "Page \(index + 1) of \(total)" }
    }
}

/// Bridges Aegis archive export metadata with standard MIME/file extensions.
public enum ExportFileNaming {
    public static func timestampedFilename(prefix: String, extension ext: String, date: Date = Date()) -> String {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyyMMdd-HHmmss"
        return "\(prefix)-\(df.string(from: date)).\(ext)"
    }

    public static func mimeType(forExtension ext: String) -> String {
        switch ext.lowercased() {
        case "json": return "application/json"
        case "txt": return "text/plain"
        case "html": return "text/html"
        case "csv": return "text/csv"
        case "zip": return "application/zip"
        case "png": return "image/png"
        default: return "application/octet-stream"
        }
    }
}
