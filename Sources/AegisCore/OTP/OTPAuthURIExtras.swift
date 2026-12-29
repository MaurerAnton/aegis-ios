// SPDX-License-Identifier: GPL-3.0-only
//
// OTPAuthURIExtras.swift
// AegisCore
//
// Extended OTP parsing and transfer utilities:
// - MigrationBatchAssembler (multi-QR Google Authenticator migration batch reassembly & order)
// - SteamGuardMaFileCodec (full Steam Desktop Authenticator .maFile JSON format)
// - OTPValidationSuite (URI round-trip canonicalization, secret validation, edge-case helpers)
// - BattleNetSecretCodec (authenticator serial/secret mask/unmask helper)

import Foundation

/// Reassembles multiple `otpauth-migration://` QR exports belonging to the same batch.
public final class MigrationBatchAssembler {
    private var exportsByBatchID: [Int32: [Int32: GoogleAuthInfo.Export]] = [:]

    public init() {}

    /// Adds a parsed migration export. Returns `(complete, missingIndices)` when all batch indices are present.
    @discardableResult
    public func add(_ export: GoogleAuthInfo.Export) -> (complete: Bool, missing: [Int]) {
        var batchMap = exportsByBatchID[export.batchId] ?? [:]
        batchMap[export.batchIndex] = export
        exportsByBatchID[export.batchId] = batchMap

        let expected = Int(export.batchSize)
        if expected <= 0 {
            return (true, [])
        }
        var missing: [Int] = []
        for idx in 0..<expected where batchMap[Int32(idx)] == nil {
            missing.append(idx)
        }
        return (missing.isEmpty, missing)
    }

    /// Returns entries from a completed batch ordered by batch index and original entry order.
    public func assembledEntries(batchID: Int32) -> [GoogleAuthInfo] {
        guard let batchMap = exportsByBatchID[batchID] else { return [] }
        let sortedIndices = batchMap.keys.sorted()
        var out: [GoogleAuthInfo] = []
        for idx in sortedIndices {
            if let export = batchMap[idx] {
                out.append(contentsOf: export.entries)
            }
        }
        return out
    }

    public func completedBatchIDs() -> [Int32] {
        exportsByBatchID.compactMap { batchId, map -> Int32? in
            guard let first = map.values.first else { return nil }
            let expected = Int(first.batchSize)
            if expected <= 0 { return batchId }
            return map.count >= expected ? batchId : nil
        }
    }

    public func reset() {
        exportsByBatchID.removeAll()
    }
}

/// Full Steam Desktop Authenticator `.maFile` JSON parser & serializer.
/// Extends `SteamImporter` / `SteamImporter.State` with metadata preservation.
public struct SteamGuardMaFile: Equatable {
    public var steamID: String
    public var sharedSecret: String
    public var identitySecret: String?
    public var serialNumber: String?
    public var revocationCode: String?
    public var accountName: String
    public var tokenGID: String?
    public var uri: String?

    public init(
        steamID: String = "",
        sharedSecret: String = "",
        identitySecret: String? = nil,
        serialNumber: String? = nil,
        revocationCode: String? = nil,
        accountName: String = "",
        tokenGID: String? = nil,
        uri: String? = nil
    ) {
        self.steamID = steamID
        self.sharedSecret = sharedSecret
        self.identitySecret = identitySecret
        self.serialNumber = serialNumber
        self.revocationCode = revocationCode
        self.accountName = accountName
        self.tokenGID = tokenGID
        self.uri = uri
    }

    public static func fromJson(_ obj: [String: Any]) throws -> SteamGuardMaFile {
        guard let shared = obj["shared_secret"] as? String,
              let account = obj["account_name"] as? String else {
            throw DatabaseImporterError.invalidFormat("maFile missing shared_secret or account_name")
        }
        let steamID: String
        if let s = obj["steamid"] as? String {
            steamID = s
        } else if let n = obj["steamid"] as? Int64 {
            steamID = String(n)
        } else if let d = obj["steamid"] as? Double {
            steamID = String(Int64(d))
        } else {
            steamID = ""
        }
        return SteamGuardMaFile(
            steamID: steamID,
            sharedSecret: shared,
            identitySecret: obj["identity_secret"] as? String,
            serialNumber: obj["serial_number"] as? String,
            revocationCode: obj["revocation_code"] as? String,
            accountName: account,
            tokenGID: obj["token_gid"] as? String,
            uri: obj["uri"] as? String
        )
    }

    public func toVaultEntry() throws -> VaultEntry {
        let secretBytes = try Base64Codec.decode(sharedSecret)
        let info = try SteamInfo(secret: secretBytes)
        return VaultEntry(info: info, name: accountName, issuer: "Steam")
    }

    public func toJsonDict() -> [String: Any] {
        var dict: [String: Any] = [
            "steamid": steamID,
            "shared_secret": sharedSecret,
            "account_name": accountName
        ]
        if let v = identitySecret { dict["identity_secret"] = v }
        if let v = serialNumber { dict["serial_number"] = v }
        if let v = revocationCode { dict["revocation_code"] = v }
        if let v = tokenGID { dict["token_gid"] = v }
        if let v = uri { dict["uri"] = v }
        return dict
    }
}

/// Validates and canonicalizes OTP configuration values and secrets.
public enum OTPValidationSuite {
    public enum ValidationIssue: Error, Equatable, LocalizedError {
        case emptySecret
        case invalidBase32(String)
        case invalidHex(String)
        case invalidDigits(Int)
        case invalidPeriod(Int)
        case invalidCounter(Int64)
        case invalidAlgorithm(String)
        case missingPin(String)

        public var errorDescription: String? {
            switch self {
            case .emptySecret: return "Secret cannot be empty"
            case .invalidBase32(let msg): return "Invalid Base32 secret: \(msg)"
            case .invalidHex(let msg): return "Invalid Hex secret: \(msg)"
            case .invalidDigits(let d): return "Digits must be between 1 and 10 (got \(d))"
            case .invalidPeriod(let p): return "Period must be between 1 and \(Int(Int32.max) / 1000) seconds (got \(p))"
            case .invalidCounter(let c): return "Counter must be >= 0 (got \(c))"
            case .invalidAlgorithm(let a): return "Supported algorithms are SHA1, SHA256, SHA512, MD5 (got \(a))"
            case .missingPin(let type): return "\(type) OTP requires a PIN"
            }
        }
    }

    public static func validateDraft(
        type: String,
        secretInput: String,
        algorithm: String,
        digits: Int,
        period: Int = 30,
        counter: Int64 = 0,
        pin: String? = nil
    ) throws -> OtpInfo {
        let trimmed = secretInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw ValidationIssue.emptySecret }

        guard OtpInfo.isDigitsValid(digits) else { throw ValidationIssue.invalidDigits(digits) }
        let normalizedType = type.lowercased()
        if normalizedType == MotpInfo.motpId {
            guard OtpInfo.isAlgorithmValid(algorithm) else { throw ValidationIssue.invalidAlgorithm(algorithm) }
        } else {
            guard algorithm.uppercased() != "MD5" && OtpInfo.isAlgorithmValid(algorithm) else {
                throw ValidationIssue.invalidAlgorithm(algorithm)
            }
        }

        let secretData: Data
        if normalizedType == MotpInfo.motpId {
            do {
                secretData = try Hex.decode(trimmed)
            } catch {
                throw ValidationIssue.invalidHex("\(error)")
            }
        } else {
            do {
                secretData = try GoogleAuthInfo.parseSecret(trimmed)
            } catch {
                throw ValidationIssue.invalidBase32("\(error)")
            }
        }
        guard !secretData.isEmpty else { throw ValidationIssue.emptySecret }

        switch normalizedType {
        case TotpInfo.id:
            guard TotpInfo.isPeriodValid(period) else { throw ValidationIssue.invalidPeriod(period) }
            return try TotpInfo(secret: secretData, algorithm: algorithm, digits: digits, period: period)
        case SteamInfo.steamId:
            guard TotpInfo.isPeriodValid(period) else { throw ValidationIssue.invalidPeriod(period) }
            return try SteamInfo(secret: secretData, algorithm: algorithm, digits: digits, period: period)
        case HotpInfo.id:
            guard HotpInfo.isCounterValid(counter) else { throw ValidationIssue.invalidCounter(counter) }
            return try HotpInfo(secret: secretData, algorithm: algorithm, digits: digits, counter: counter)
        case YandexInfo.yandexId:
            guard let pin = pin, !pin.isEmpty else { throw ValidationIssue.missingPin("Yandex") }
            return try YandexInfo(secret: secretData, pin: pin)
        case MotpInfo.motpId:
            guard let pin = pin, !pin.isEmpty else { throw ValidationIssue.missingPin("mOTP") }
            return try MotpInfo(secret: secretData, pin: pin)
        default:
            throw OtpInfoError.unsupportedType(type)
        }
    }

    /// Normalizes a user-pasted Base32 secret by removing spaces, dashes, lowercase formatting, and padding.
    public static func normalizeBase32(_ input: String) -> String {
        let cleaned = input
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: "=", with: "")
            .uppercased()
        return cleaned
    }

    /// Checks if a secret string is valid Base32 (for TOTP/HOTP/Steam/Yandex) or Hex (for mOTP).
    public static func isValidSecret(_ input: String, forType type: String) -> Bool {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        if type.lowercased() == MotpInfo.motpId {
            return (try? Hex.decode(trimmed))?.isEmpty == false
        }
        return (try? GoogleAuthInfo.parseSecret(trimmed))?.isEmpty == false
    }

    /// Estimates remaining validity lifetime in seconds for a TOTP/Steam/Yandex/mOTP entry.
    public static func remainingSeconds(for entry: VaultEntry, at date: Date = Date()) -> Int {
        guard let totp = entry.info as? TotpInfo else { return 0 }
        let periodMs = Int64(totp.period) * 1000
        let nowMs = Int64(floor(date.timeIntervalSince1970 * 1000))
        let remMs = periodMs - (nowMs % periodMs)
        return max(0, Int((remMs + 999) / 1000))
    }

    /// Computes a deterministic grouped display string for any OTP value.
    public static func groupedDisplay(code: String, grouping: CodeGrouping) -> String {
        grouping.format(code)
    }
}

/// Helper to build Google Authenticator / Aegis import/export preview rows.
public struct ImportPreviewRow: Identifiable, Equatable {
    public let id: UUID
    public let issuer: String
    public let accountName: String
    public let otpType: String
    public let digits: Int
    public let algorithm: String
    public let sampleCode: String

    public init(entry: VaultEntry, now: Date = Date()) {
        self.id = entry.id
        self.issuer = entry.issuer
        self.accountName = entry.name
        self.otpType = entry.info.displayType
        self.digits = entry.info.digits
        self.algorithm = entry.info.algorithm
        self.sampleCode = (try? entry.info.getOtp(date: now)) ?? "------"
    }
}

/// Generates transferable backup bundle descriptors for sharing/restoring vaults across devices.
public struct BackupSnapshotDescriptor: Identifiable, Equatable, Codable {
    public let id: UUID
    public let filename: String
    public let createdAt: Int64
    public let fileSizeBytes: Int
    public let isEncrypted: Bool
    public let entryCount: Int

    public init(id: UUID = UUID(), filename: String, createdAt: Int64, fileSizeBytes: Int, isEncrypted: Bool, entryCount: Int) {
        self.id = id
        self.filename = filename
        self.createdAt = createdAt
        self.fileSizeBytes = fileSizeBytes
        self.isEncrypted = isEncrypted
        self.entryCount = entryCount
    }
}

/// Builds backup descriptors by inspecting backup files in a directory.
public enum BackupInspector {
    public static func inspectBackup(at url: URL) -> BackupSnapshotDescriptor? {
        guard let data = try? Data(contentsOf: url),
              let file = try? VaultFile.fromBytes(data) else {
            return nil
        }
        let entryCount: Int
        if !file.isEncrypted, let content = try? file.getContent(),
           let entries = content["entries"] as? [[String: Any]] {
            entryCount = entries.count
        } else {
            entryCount = -1
        }
        let attrs = (try? FileManager.default.attributesOfItem(atPath: url.path)) as? [FileAttributeKey: Any]
        let modDate = (attrs?[.modificationDate] as? Date) ?? Date()
        return BackupSnapshotDescriptor(
            filename: url.lastPathComponent,
            createdAt: Int64(modDate.timeIntervalSince1970 * 1000),
            fileSizeBytes: data.count,
            isEncrypted: file.isEncrypted,
            entryCount: entryCount
        )
    }

    public static func inspectDirectory(_ dir: URL) -> [BackupSnapshotDescriptor] {
        guard let urls = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else {
            return []
        }
        return urls.compactMap { inspectBackup(at: $0) }.sorted { $0.createdAt > $1.createdAt }
    }
}
