// SPDX-License-Identifier: GPL-3.0-only
//
// SecurityServices.swift
// AegisCore
//
// Faithful Swift port of Aegis security helpers:
// - KeyStoreHandle & BiometricSlotInitializer (`crypto/KeyStoreHandle.java`, `helpers/BiometricSlotInitializer.java`)
// - SecretGenerator (CSPRNG Base32 secret generation for manual entry)
// - TOTPWindowValidator (RFC 6238 time-window skew validation)
// - VaultMigrationService (legacy v1/v2 vault upgrades, group & preference migrations)
// - AegisCsvCodec (CSV export/import for interoperability)

import Foundation

/// Handles secure biometric/slot initialization matching `BiometricSlotInitializer.java`.
public final class BiometricSlotInitializer {
    public enum InitError: Error, LocalizedError {
        case encryptionRequired
        case keychainFailed
        case slotCreationFailed(String)

        public var errorDescription: String? {
            switch self {
            case .encryptionRequired: return "Vault must be encrypted before enabling biometrics"
            case .keychainFailed: return "Unable to persist biometric wrapping key in Keychain"
            case .slotCreationFailed(let msg): return "Unable to create biometric slot: \(msg)"
            }
        }
    }

    public init() {}

    /// Creates and attaches a BiometricSlot to the given credentials, storing the random wrap key in Keychain.
    public func initializeBiometricSlot(on creds: VaultFileCredentials) throws -> VaultFileCredentials {
        let wrapKey = CryptoUtils.generateKey()
        guard KeychainHelper.save(key: "biometric_wrap_key", data: wrapKey) else {
            throw InitError.keychainFailed
        }
        let bioSlot = BiometricSlot()
        do {
            try bioSlot.setKey(masterKey: creds.key, cipherKey: wrapKey)
        } catch {
            throw InitError.slotCreationFailed(error.localizedDescription)
        }
        var updatedSlots = creds.slots.slots.filter { !($0 is BiometricSlot) }
        updatedSlots.append(bioSlot)
        return VaultFileCredentials(key: creds.key, slots: SlotList(slots: updatedSlots))
    }

    /// Removes all BiometricSlots and deletes the Keychain wrap key.
    public func tearDownBiometricSlot(on creds: VaultFileCredentials) -> VaultFileCredentials {
        KeychainHelper.delete(key: "biometric_wrap_key")
        let remaining = creds.slots.slots.filter { !($0 is BiometricSlot) }
        return VaultFileCredentials(key: creds.key, slots: SlotList(slots: remaining))
    }
}

/// Cryptographically secure secret generator for manual entry.
public enum SecretGenerator {
    public enum EntropyBits: Int, CaseIterable, Identifiable {
        case bits128 = 128
        case bits160 = 160
        case bits192 = 192
        case bits256 = 256

        public var id: Int { rawValue }
        public var title: String { "\(rawValue) bits" }
    }

    public static func generateBase32(entropyBits: EntropyBits = .bits160) -> String {
        let byteCount = entropyBits.rawValue / 8
        let random = CryptoUtils.generateRandomBytes(byteCount)
        return Base32.encode(random)
    }

    public static func generateHex(entropyBits: EntropyBits = .bits128) -> String {
        let byteCount = entropyBits.rawValue / 8
        let random = CryptoUtils.generateRandomBytes(byteCount)
        return Hex.encode(random)
    }
}

/// Validates TOTP codes within a clock-skew window (RFC 6238 standard ±1 step).
public enum TOTPWindowValidator {
    public struct ValidationResult: Equatable {
        public let matchedStepOffset: Int
        public let matchedTime: Int64

        public init(matchedStepOffset: Int, matchedTime: Int64) {
            self.matchedStepOffset = matchedStepOffset
            self.matchedTime = matchedTime
        }
    }

    public static func validate(
        code: String,
        secret: Data,
        algorithm: String = "SHA1",
        digits: Int = 6,
        period: Int = 30,
        atTime seconds: Int64,
        window: Int = 1
    ) -> ValidationResult? {
        let normalizedCode = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard normalizedCode.count == digits else { return nil }
        let baseCounter = seconds / Int64(period)
        for offset in stride(from: -window, through: window, by: 1) {
            let candidateCounter = baseCounter + Int64(offset)
            if candidateCounter < 0 { continue }
            let otp = HOTP.generateOTP(secret: secret, algorithm: "Hmac" + algorithm, digits: digits, counter: candidateCounter)
            if otp.stringValue == normalizedCode {
                return ValidationResult(matchedStepOffset: offset, matchedTime: timeSeconds(forCounter: candidateCounter, period: period))
            }
        }
        return nil
    }

    /// Synchronizes a TOTP entry counter/time based on a known valid 6-8 digit code.
    public static func computeTimeSyncOffset(
        code: String,
        secret: Data,
        algorithm: String = "SHA1",
        digits: Int = 6,
        period: Int = 30,
        currentTime: Int64,
        window: Int = 10
    ) -> Int {
        let baseCounter = currentTime / Int64(period)
        for offset in stride(from: -window, through: window, by: 1) {
            let counter = baseCounter + Int64(offset)
            if counter < 0 { continue }
            let otp = HOTP.generateOTP(secret: secret, algorithm: "Hmac" + algorithm, digits: digits, counter: counter)
            if otp.stringValue == code.trimmingCharacters(in: .whitespacesAndNewlines) {
                return offset * period
            }
        }
        return 0
    }

    private static func timeSeconds(forCounter counter: Int64, period: Int) -> Int64 {
        counter * Int64(period)
    }
}

/// Legacy vault & preference migration helpers matching Aegis v1/v2/v3 migration paths.
public enum VaultMigrationService {
    /// Migrates a v1 or v2 vault JSON dictionary to v3 format (migrating string `group` fields to `groups` UUID list).
    public static func migrateVaultDictionary(_ dict: [String: Any]) throws -> [String: Any] {
        var result = dict
        let version = result["version"] as? Int ?? 1
        guard version <= Vault.version else {
            throw VaultError.unsupportedVersion("\(version)")
        }

        var groups: [[String: Any]] = (result["groups"] as? [[String: Any]]) ?? []
        var nameToUUID: [String: String] = [:]
        for g in groups {
            if let name = g["name"] as? String, let uuid = g["uuid"] as? String {
                nameToUUID[name] = uuid
            }
        }

        if var entries = result["entries"] as? [[String: Any]] {
            for idx in 0..<entries.count {
                var entry = entries[idx]
                // Migrate legacy Base32 padding on secrets (andOTP style `====`)
                if var info = entry["info"] as? [String: Any],
                   let secretStr = info["secret"] as? String {
                    info["secret"] = secretStr.replacingOccurrences(of: "=", with: "")
                    // Migrate legacy MD5 algorithm on non-mOTP entries
                    if (entry["type"] as? String) != MotpInfo.motpId && (info["algo"] as? String) == "MD5" {
                        info["algo"] = OtpInfo.defaultAlgorithm
                    }
                    entry["info"] = info
                }

                if entry["groups"] == nil, let oldGroup = entry["group"] as? String, !oldGroup.isEmpty {
                    let groupUUID: String
                    if let existing = nameToUUID[oldGroup] {
                        groupUUID = existing
                    } else {
                        let newUUID = UUID().uuidString.lowercased()
                        nameToUUID[oldGroup] = newUUID
                        groups.append(["uuid": newUUID, "name": oldGroup])
                        groupUUID = newUUID
                    }
                    entry["groups"] = [groupUUID]
                    entry.removeValue(forKey: "group")
                }
                entries[idx] = entry
            }
            result["entries"] = entries
        }
        result["groups"] = groups
        result["version"] = Vault.version
        if result["icons_optimized"] == nil {
            result["icons_optimized"] = true
        }
        return result
    }

    /// Migrates legacy `pref_android_backups` key to built-in `pref_backups` if present.
    public static func runPreferenceMigrations(preferences: Preferences, defaults: UserDefaults) {
        preferences.migratePreferences()
        let legacyAndroidKey = "aegis_pref_pref_android_backups"
        if let legacy = defaults.object(forKey: legacyAndroidKey) as? Bool, legacy {
            preferences.isBackupsEnabled = true
            defaults.removeObject(forKey: legacyAndroidKey)
        }
        if preferences.getPasswordReminderTimestamp() == 0 {
            preferences.resetPasswordReminderTimestamp()
        }
    }
}

/// CSV export & import codec for Aegis vault entries.
public enum AegisCsvCodec {
    public static let headerColumns = [
        "issuer", "name", "type", "algo", "digits", "secret",
        "period", "counter", "pin", "note", "favorite", "groups"
    ]

    public static func exportCSV(entries: [VaultEntry], groups: [VaultGroup]) -> String {
        let groupNames = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0.name) })
        var lines: [String] = [headerColumns.joined(separator: ",")]
        for entry in entries {
            let info = entry.info
            let secretStr = (info is MotpInfo) ? Hex.encode(info.secret) : Base32.encode(info.secret)
            let periodStr = (info is TotpInfo) ? String((info as! TotpInfo).period) : ""
            let counterStr = (info is HotpInfo) ? String((info as! HotpInfo).counter) : ""
            let pinStr = (info as? YandexInfo)?.pin ?? (info as? MotpInfo)?.pin ?? ""
            let entryGroupNames = entry.groups.compactMap { groupNames[$0] }.sorted().joined(separator: ";")
            let row = [
                escapeCSV(entry.issuer),
                escapeCSV(entry.name),
                escapeCSV(info.typeId),
                escapeCSV(info.algorithm),
                String(info.digits),
                escapeCSV(secretStr),
                periodStr,
                counterStr,
                escapeCSV(pinStr),
                escapeCSV(entry.note),
                entry.isFavorite ? "true" : "false",
                escapeCSV(entryGroupNames)
            ].joined(separator: ",")
            lines.append(row)
        }
        return lines.joined(separator: "\n")
    }

    public static func importCSV(_ text: String) throws -> DatabaseImporterResult {
        let rows = CsvParser.parse(text)
        guard let header = rows.first else {
            throw DatabaseImporterError.invalidFormat("Empty CSV file")
        }
        let colMap: [String: Int] = Dictionary(uniqueKeysWithValues: header.enumerated().map { ($1.lowercased(), $0) })
        guard let issuerIdx = colMap["issuer"], let secretIdx = colMap["secret"] else {
            throw DatabaseImporterError.invalidFormat("CSV missing required issuer or secret columns")
        }

        var result = DatabaseImporterResult()
        var groupByName: [String: VaultGroup] = [:]

        for row in rows.dropFirst() {
            do {
                func value(_ key: String) -> String {
                    guard let idx = colMap[key], idx < row.count else { return "" }
                    return row[idx].trimmingCharacters(in: .whitespacesAndNewlines)
                }

                let issuer = issuerIdx < row.count ? row[issuerIdx] : ""
                let name = value("name")
                let type = value("type").lowercased()
                let algo = value("algo").isEmpty ? OtpInfo.defaultAlgorithm : value("algo")
                let digits = Int(value("digits")) ?? OtpInfo.defaultDigits
                let secretStr = secretIdx < row.count ? row[secretIdx] : ""
                guard !secretStr.isEmpty else {
                    throw DatabaseImporterEntryException("Empty secret", raw: "\(row)")
                }
                let isMotp = type == MotpInfo.motpId
                let secret = try isMotp ? Hex.decode(secretStr) : Base32.decode(secretStr)
                let period = Int(value("period")) ?? (isMotp ? MotpInfo.motpPeriod : TotpInfo.defaultPeriod)
                let counter = Int64(value("counter")) ?? 0
                let pin = value("pin")

                let info: OtpInfo
                switch type {
                case "totp":
                    info = try TotpInfo(secret: secret, algorithm: algo, digits: digits, period: period)
                case "hotp":
                    info = try HotpInfo(secret: secret, algorithm: algo, digits: digits, counter: counter)
                case "steam":
                    info = try SteamInfo(secret: secret, algorithm: algo, digits: digits, period: period)
                case "yandex":
                    info = try YandexInfo(secret: secret, pin: pin.isEmpty ? nil : pin)
                case "motp":
                    info = try MotpInfo(secret: secret, pin: pin.isEmpty ? nil : pin)
                default:
                    info = try TotpInfo(secret: secret, algorithm: algo, digits: digits, period: period)
                }

                let entry = VaultEntry(info: info, name: name, issuer: issuer)
                entry.note = value("note")
                entry.isFavorite = value("favorite").lowercased() == "true"

                let groupList = value("groups")
                    .components(separatedBy: ";")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                for gName in groupList {
                    let group: VaultGroup
                    if let existing = groupByName[gName] {
                        group = existing
                    } else if let existing = result.groups.values.first(where: { $0.name == gName }) {
                        group = existing
                    } else {
                        let created = VaultGroup(name: gName)
                        result.addGroup(created)
                        group = created
                    }
                    groupByName[gName] = group
                    entry.addGroup(group.id)
                }
                result.addEntry(entry)
            } catch let err as DatabaseImporterEntryException {
                result.addError(err)
            } catch {
                result.addError(DatabaseImporterEntryException("\(error)", raw: "\(row)"))
            }
        }
        return result
    }

    private static func escapeCSV(_ s: String) -> String {
        if s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r") {
            return "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return s
    }
}

/// Static manifest describing all Android backup sources supported by Aegis importers.
public struct ImporterDescriptor: Identifiable, Equatable {
    public let id: String
    public let name: String
    public let summary: String
    public let supportsEncryption: Bool
    public let androidPackage: String?
    public let androidSubPath: String?

    public init(id: String, name: String, summary: String, supportsEncryption: Bool, androidPackage: String? = nil, androidSubPath: String? = nil) {
        self.id = id
        self.name = name
        self.summary = summary
        self.supportsEncryption = supportsEncryption
        self.androidPackage = androidPackage
        self.androidSubPath = androidSubPath
    }

    public static let catalog: [ImporterDescriptor] = [
        ImporterDescriptor(id: "aegis", name: "Aegis Authenticator", summary: "Plaintext or encrypted Aegis JSON vault (files are 100% cross-compatible with Android Aegis)", supportsEncryption: true, androidPackage: "com.beemdevelopment.aegis", androidSubPath: "files/aegis.json"),
        ImporterDescriptor(id: "google_uri", name: "Google Authenticator (URI list)", summary: "Newline-separated otpauth:// or motp:// URIs", supportsEncryption: false),
        ImporterDescriptor(id: "andotp", name: "andOTP", summary: "Plaintext JSON, PBKDF2 encrypted, or legacy SHA-256 encrypted andOTP backups", supportsEncryption: true),
        ImporterDescriptor(id: "2fas", name: "2FAS Authenticator", summary: "2FAS v1-v4 plaintext or PBKDF2-SHA256 encrypted .2fas files", supportsEncryption: true),
        ImporterDescriptor(id: "freeotp", name: "FreeOTP", summary: "FreeOTP v1 XML or FreeOTP v2 serialized HashMap with PBKDF2 + AES-GCM", supportsEncryption: true),
        ImporterDescriptor(id: "freeotp_plus", name: "FreeOTP+", summary: "FreeOTP+ JSON export or internal SharedPreferences XML", supportsEncryption: false),
        ImporterDescriptor(id: "bitwarden", name: "Bitwarden", summary: "Bitwarden JSON or CSV export with login_totp fields", supportsEncryption: false),
        ImporterDescriptor(id: "proton", name: "Proton Authenticator", summary: "Proton Authenticator plaintext or Argon2id + AES-GCM encrypted JSON export", supportsEncryption: true),
        ImporterDescriptor(id: "stratum", name: "Stratum / Authenticator Pro", summary: "Authenticator Pro JSON, Argon2id-AES-GCM encrypted, legacy PBKDF2-AES-CBC, or internal SQLite DB", supportsEncryption: true),
        ImporterDescriptor(id: "ente_auth", name: "Ente Auth", summary: "Ente Auth plaintext URI export", supportsEncryption: false),
        ImporterDescriptor(id: "authy", name: "Authy", summary: "Authy SharedPreferences XML (plaintext or PBKDF2 + AES-CBC encrypted)", supportsEncryption: true),
        ImporterDescriptor(id: "battlenet", name: "Battle.net Authenticator", summary: "Battle.net SharedPreferences XML with masked serial and secret", supportsEncryption: false),
        ImporterDescriptor(id: "steam", name: "Steam", summary: "Steam Guard JSON export (new and legacy formats)", supportsEncryption: false),
        ImporterDescriptor(id: "totp_authenticator", name: "TOTP Authenticator", summary: "TOTP Authenticator encrypted backup or internal XML", supportsEncryption: true),
        ImporterDescriptor(id: "authenticator_plus", name: "Authenticator Plus", summary: "Password-protected ZIP archive containing Accounts.txt URIs", supportsEncryption: true),
        ImporterDescriptor(id: "duo", name: "Duo", summary: "Duo accounts.json export", supportsEncryption: false),
        ImporterDescriptor(id: "winauth", name: "WinAuth", summary: "WinAuth URI export (issuer mapped to account, name set to WinAuth)", supportsEncryption: false),
        ImporterDescriptor(id: "google_authenticator", name: "Google Authenticator (SQLite)", summary: "Google Authenticator SQLite database export", supportsEncryption: false),
        ImporterDescriptor(id: "microsoft_authenticator", name: "Microsoft Authenticator (SQLite)", summary: "Microsoft Authenticator PhoneFactor SQLite database", supportsEncryption: false)
    ]
}
