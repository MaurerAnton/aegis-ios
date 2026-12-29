// SPDX-License-Identifier: GPL-3.0-only
//
// DatabaseImporter.swift
// AegisCore
//
// Faithful Swift port of Aegis `importers/DatabaseImporter.java` and all importer formats:
// - GoogleAuthUriImporter
// - EnteAuthImporter
// - WinAuthImporter
// - AegisImporter
// - BitwardenImporter
// - SteamImporter
// - DuoImporter
// - BattleNetImporter
// - ProtonAuthenticatorImporter
// - StratumImporter
// - AndOtpImporter
// - TwoFASImporter
// - FreeOtpImporter & FreeOtpPlusImporter
// - TotpAuthenticatorImporter
// - AuthyImporter
// - AuthenticatorPlusImporter
// - GoogleAuthImporter & MicrosoftAuthImporter

import Foundation

public enum DatabaseImporterError: Error, Equatable, LocalizedError {
    case generic(String)
    case encryptedRequiresPassword
    case invalidFormat(String)
    case unsupportedVersion(String)
    case entryError(String, String?)
    case decryptionFailed

    public var errorDescription: String? {
        switch self {
        case .generic(let msg): return msg
        case .encryptedRequiresPassword: return "This backup file is encrypted and requires a password"
        case .invalidFormat(let msg): return "Invalid backup format: \(msg)"
        case .unsupportedVersion(let msg): return msg
        case .entryError(let msg, let raw): return raw.map { "\(msg) (\($0))" } ?? msg
        case .decryptionFailed: return "Decryption failed (wrong password or corrupted file)"
        }
    }
}

/// Entry-level import error (matches `DatabaseImporterEntryException.java`).
public struct DatabaseImporterEntryException: Error, LocalizedError {
    public let message: String
    public let rawEntry: String?

    public init(_ message: String, raw: String? = nil) {
        self.message = message
        self.rawEntry = raw
    }

    public var errorDescription: String? { message }
}

/// Result container returned by `DatabaseImporter.State.convert()`.
public struct DatabaseImporterResult {
    public var entries: UUIDMap<VaultEntry> = UUIDMap()
    public var groups: UUIDMap<VaultGroup> = UUIDMap()
    public var errors: [DatabaseImporterEntryException] = []

    public init() {}

    public mutating func addEntry(_ entry: VaultEntry) {
        try? entries.add(entry)
    }

    public mutating func addGroup(_ group: VaultGroup) {
        if !groups.has(group) {
            try? groups.add(group)
        }
    }

    public mutating func addError(_ error: DatabaseImporterEntryException) {
        errors.append(error)
    }
}

/// Base protocol/class for all database importers.
public protocol DatabaseImporterProtocol {
    var name: String { get }
    var identifier: String { get }
    func read(data: Data, isInternal: Bool) throws -> DatabaseImporterState
}

/// Base state representing either decrypted or encrypted backup contents.
public protocol DatabaseImporterState {
    var isEncrypted: Bool { get }
    func convert() throws -> DatabaseImporterResult
    func decrypt(password: String) throws -> DatabaseImporterState
}

/// Registry of all Aegis importers.
public enum ImporterCatalog {
    public static func allImporters() -> [DatabaseImporterProtocol] {
        [
            AegisImporter(),
            GoogleAuthUriImporter(),
            AndOtpImporter(),
            TwoFASImporter(),
            FreeOtpImporter(),
            FreeOtpPlusImporter(),
            BitwardenImporter(),
            ProtonAuthenticatorImporter(),
            StratumImporter(),
            EnteAuthImporter(),
            AuthyImporter(),
            BattleNetImporter(),
            SteamImporter(),
            TotpAuthenticatorImporter(),
            AuthenticatorPlusImporter(),
            DuoImporter(),
            WinAuthImporter(),
            GoogleAuthImporter(),
            MicrosoftAuthImporter()
        ]
    }

    /// Auto-detects and parses a backup file using all registered importers (for "Import from file").
    public static func autoDetect(data: Data, fileName: String? = nil, isInternal: Bool = false) -> (importer: DatabaseImporterProtocol, state: DatabaseImporterState)? {
        let lowerName = fileName?.lowercased() ?? ""
        // Prioritize by file extension where highly specific
        let prioritized: [DatabaseImporterProtocol]
        if lowerName.hasSuffix(".2fas") {
            prioritized = [TwoFASImporter()]
        } else if lowerName.hasSuffix(".sqlite") || lowerName.hasSuffix(".db") || lowerName.hasSuffix(".db3") {
            prioritized = [GoogleAuthImporter(), MicrosoftAuthImporter(), StratumImporter()]
        } else if lowerName.hasSuffix(".zip") {
            prioritized = [AuthenticatorPlusImporter()]
        } else if lowerName == "accounts.txt" {
            prioritized = [GoogleAuthUriImporter(), EnteAuthImporter(), WinAuthImporter()]
        } else {
            prioritized = allImporters()
        }
        for importer in prioritized {
            if let state = try? importer.read(data: data, isInternal: isInternal) {
                return (importer, state)
            }
        }
        return nil
    }
}

// MARK: - GoogleAuthUriImporter

/// Parses newline-separated `otpauth://` / `motp://` URIs (also used by EnteAuth and WinAuth).
public struct GoogleAuthUriImporter: DatabaseImporterProtocol {
    public let name = "Google Authenticator (URI list)"
    public let identifier = "google_uri"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        guard let text = String(data: data, encoding: .utf8) else {
            throw DatabaseImporterError.invalidFormat("File is not valid UTF-8")
        }
        let lines = text
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return UriListState(lines: lines)
    }

    public struct UriListState: DatabaseImporterState {
        public let isEncrypted = false
        public let lines: [String]

        public init(lines: [String]) {
            self.lines = lines
        }

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for line in lines {
                do {
                    let googleInfo = try GoogleAuthInfo.parseUri(line)
                    result.addEntry(VaultEntry(googleAuthInfo: googleInfo))
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: line))
                }
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - EnteAuthImporter

public struct EnteAuthImporter: DatabaseImporterProtocol {
    public let name = "Ente Auth"
    public let identifier = "ente_auth"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        try GoogleAuthUriImporter().read(data: data, isInternal: isInternal)
    }
}

// MARK: - WinAuthImporter

public struct WinAuthImporter: DatabaseImporterProtocol {
    public let name = "WinAuth"
    public let identifier = "winauth"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        let inner = try GoogleAuthUriImporter().read(data: data, isInternal: isInternal)
        return WinAuthState(inner: inner)
    }

    public struct WinAuthState: DatabaseImporterState {
        public let inner: DatabaseImporterState
        public var isEncrypted: Bool { inner.isEncrypted }

        public func convert() throws -> DatabaseImporterResult {
            let result = try inner.convert()
            for entry in result.entries.values {
                entry.issuer = entry.name
                entry.name = "WinAuth"
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            WinAuthState(inner: try inner.decrypt(password: password))
        }
    }
}

// MARK: - AegisImporter

public struct AegisImporter: DatabaseImporterProtocol {
    public let name = "Aegis Authenticator"
    public let identifier = "aegis"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        do {
            let file = try VaultFile.fromBytes(data)
            if file.isEncrypted {
                return AegisEncryptedState(file: file)
            }
            return AegisDecryptedState(obj: try file.getContent(), creds: nil)
        } catch {
            throw DatabaseImporterError.invalidFormat("\(error)")
        }
    }

    public struct AegisEncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let file: VaultFile

        public var slots: SlotList {
            file.header?.slots ?? SlotList()
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let pwSlots = slots.findAll(PasswordSlot.self)
            let masterKey = try VaultFileCredentials.decryptWithPassword(password: password, slots: pwSlots)
            let creds = VaultFileCredentials(key: masterKey, slots: slots)
            return try decrypt(creds: creds)
        }

        public func decrypt(creds: VaultFileCredentials) throws -> AegisDecryptedState {
            let obj = try file.getContent(creds: creds)
            return AegisDecryptedState(obj: obj, creds: creds)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct AegisDecryptedState: DatabaseImporterState {
        public let isEncrypted = false
        public let obj: [String: Any]
        public let creds: VaultFileCredentials?

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()

            if let groupArr = obj["groups"] as? [[String: Any]] {
                for groupObj in groupArr {
                    do {
                        let group = try VaultGroup.fromJson(groupObj)
                        result.addGroup(group)
                    } catch {
                        result.addError(DatabaseImporterEntryException("\(error)", raw: "\(groupObj)"))
                    }
                }
            }

            guard let entryArr = obj["entries"] as? [[String: Any]] else {
                throw DatabaseImporterError.invalidFormat("Missing entries array")
            }

            for entryObj in entryArr {
                do {
                    let entry = try VaultEntry.fromJson(entryObj)
                    for groupId in entry.groups {
                        if !result.groups.has(groupId) {
                            entry.removeGroup(groupId)
                        }
                    }
                    result.addEntry(entry)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(entryObj)"))
                }
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - BitwardenImporter

public struct BitwardenImporter: DatabaseImporterProtocol {
    public let name = "Bitwarden"
    public let identifier = "bitwarden"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        guard let text = String(data: data, encoding: .utf8) else {
            throw DatabaseImporterError.invalidFormat("Bitwarden file is not valid UTF-8")
        }
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let items = obj["items"] as? [[String: Any]] {
            var entries: [String] = []
            for item in items {
                if let login = item["login"] as? [String: Any],
                   let totp = login["totp"] as? String,
                   !totp.isEmpty {
                    entries.append(totp)
                }
            }
            return State(entries: entries)
        }

        // Fallback to CSV format with `login_totp` column
        let rows = CsvParser.parse(text)
        guard let header = rows.first else {
            return State(entries: [])
        }
        let colIndex = header.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces).lowercased() == "login_totp" })
        var entries: [String] = []
        if let idx = colIndex {
            for row in rows.dropFirst() where idx < row.count {
                let val = row[idx].trimmingCharacters(in: .whitespacesAndNewlines)
                if !val.isEmpty {
                    entries.append(val)
                }
            }
        }
        return State(entries: entries)
    }

    public struct State: DatabaseImporterState {
        public let isEncrypted = false
        public let entries: [String]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for raw in entries {
                do {
                    let info = try Self.parseUri(raw)
                    result.addEntry(VaultEntry(googleAuthInfo: info))
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: raw))
                }
            }
            return result
        }

        public static func parseUri(_ raw: String) throws -> GoogleAuthInfo {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if let comps = URLComponents(string: trimmed),
               comps.scheme?.lowercased() == "steam" {
                guard let authority = comps.host, !authority.isEmpty else {
                    throw GoogleAuthInfoError.emptySecret
                }
                let secret = try Base32.decode(authority)
                let steam = try SteamInfo(secret: secret)
                return GoogleAuthInfo(info: steam, accountName: "Steam account", issuer: "Steam")
            }
            return try GoogleAuthInfo.parseUri(trimmed)
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - SteamImporter

public struct SteamImporter: DatabaseImporterProtocol {
    public let name = "Steam"
    public let identifier = "steam"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw DatabaseImporterError.invalidFormat("Steam backup must be a JSON object")
        }
        var objs: [[String: Any]] = []
        if let accounts = obj["accounts"] as? [String: Any] {
            for (_, value) in accounts {
                if let dict = value as? [String: Any] {
                    objs.append(dict)
                }
            }
        } else {
            objs.append(obj)
        }
        return State(objs: objs)
    }

    public struct State: DatabaseImporterState {
        public let isEncrypted = false
        public let objs: [[String: Any]]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for obj in objs {
                do {
                    guard let sharedB64 = obj["shared_secret"] as? String,
                          let account = obj["account_name"] as? String else {
                        throw DatabaseImporterEntryException("Missing shared_secret or account_name", raw: "\(obj)")
                    }
                    let secret = try Base64Codec.decode(sharedB64)
                    let info = try SteamInfo(secret: secret)
                    result.addEntry(VaultEntry(info: info, name: account, issuer: "Steam"))
                } catch let err as DatabaseImporterEntryException {
                    result.addError(err)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(obj)"))
                }
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - DuoImporter

public struct DuoImporter: DatabaseImporterProtocol {
    public let name = "Duo"
    public let identifier = "duo"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        guard let array = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            throw DatabaseImporterError.invalidFormat("Duo backup must be a JSON array")
        }
        return State(array: array)
    }

    public struct State: DatabaseImporterState {
        public let isEncrypted = false
        public let array: [[String: Any]]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for entry in array {
                do {
                    let label = entry["name"] as? String ?? ""
                    guard let otpData = entry["otpGenerator"] as? [String: Any],
                          let secretStr = otpData["otpSecret"] as? String else {
                        throw DatabaseImporterEntryException("Missing otpGenerator.otpSecret", raw: "\(entry)")
                    }
                    let secret = try Base32.decode(secretStr)
                    let otp: OtpInfo
                    if let counterVal = otpData["counter"] {
                        let counter: Int64
                        if let n = counterVal as? Int64 {
                            counter = n
                        } else if let n = counterVal as? Int {
                            counter = Int64(n)
                        } else if let n = counterVal as? Double {
                            counter = Int64(n)
                        } else {
                            throw DatabaseImporterEntryException("Invalid counter", raw: "\(entry)")
                        }
                        otp = try HotpInfo(secret: secret, counter: counter)
                    } else {
                        otp = try TotpInfo(secret: secret)
                    }
                    result.addEntry(VaultEntry(info: otp, name: label, issuer: ""))
                } catch let err as DatabaseImporterEntryException {
                    result.addError(err)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(entry)"))
                }
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - BattleNetImporter

public struct BattleNetImporter: DatabaseImporterProtocol {
    public let name = "Battle.net Authenticator"
    public let identifier = "battlenet"

    private static let maskKey: Data = {
        try! Hex.decode("398e27fc50276a656065b0e525f4c06c04c61075286b8e7aeda59da9813b5dd6c80d2fb38068773fa59ba47c17ca6c6479015c1d5b8b8f6b9a")
    }()

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        let serialKey = "com.blizzard.messenger.AUTHENTICATOR_SERIAL"
        let secretKey = "com.blizzard.messenger.AUTHENTICATOR_DEVICE_SECRET"

        let xmlEntries = try PreferenceParser.parse(data: data)
        var serial = ""
        var secretValue: String?
        for entry in xmlEntries {
            if entry.name == secretKey {
                secretValue = entry.value
            } else if entry.name == serialKey {
                serial = entry.value
            }
        }
        guard let secret = secretValue else {
            throw DatabaseImporterError.invalidFormat("Key not found: \(secretKey)")
        }
        return State(serial: serial, secretValue: secret)
    }

    public struct State: DatabaseImporterState {
        public let isEncrypted = false
        public let serial: String
        public let secretValue: String

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            do {
                let unmaskedSerial = serial.isEmpty ? "" : try Self.unmask(serial)
                let unmaskedSecretHex = try Self.unmask(secretValue)
                let secret = try Hex.decode(unmaskedSecretHex)
                let info = try TotpInfo(secret: secret, algorithm: OtpInfo.defaultAlgorithm, digits: 8, period: TotpInfo.defaultPeriod)
                result.addEntry(VaultEntry(info: info, name: unmaskedSerial, issuer: "Battle.net"))
            } catch {
                result.addError(DatabaseImporterEntryException("\(error)", raw: secretValue))
            }
            return result
        }

        public static func unmask(_ hexString: String) throws -> String {
            let masked = try Hex.decode(hexString)
            let key = BattleNetImporter.maskKey
            var bytes: [UInt8] = []
            bytes.reserveCapacity(masked.count)
            let mBytes = [UInt8](masked)
            let kBytes = [UInt8](key)
            for i in 0..<mBytes.count {
                bytes.append(mBytes[i] ^ kBytes[i % kBytes.count])
            }
            return String(bytes: bytes, encoding: .utf8) ?? String(bytes: bytes, encoding: .isoLatin1) ?? ""
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - ProtonAuthenticatorImporter

public struct ProtonAuthenticatorImporter: DatabaseImporterProtocol {
    public let name = "Proton Authenticator"
    public let identifier = "proton"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw DatabaseImporterError.invalidFormat("Proton export must be a JSON object")
        }
        if let saltStr = json["salt"] as? String,
           let contentStr = json["content"] as? String {
            guard let version = json["version"] as? Int else {
                throw DatabaseImporterError.invalidFormat("Missing version")
            }
            guard version == 1 else {
                throw DatabaseImporterError.unsupportedVersion("Unsupported version: \(version)")
            }
            let salt = try Base64Codec.decode(saltStr)
            let content = try Base64Codec.decode(contentStr)
            return EncryptedState(salt: salt, content: content)
        }
        return DecryptedState(json: json)
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let salt: Data
        public let content: Data

        private static let aad = Data("proton.authenticator.export.v1".utf8)

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let key: Data
            do {
                key = try CryptoHelpers.argon2(
                    password: Data(password.utf8),
                    salt: salt,
                    memoryKB: 19 * 1024,
                    iterations: 2,
                    parallelism: 1,
                    tagLength: 32,
                    type: .id,
                    version: 0x13
                )
            } catch {
                throw DatabaseImporterError.generic("Argon2id derivation failed: \(error)")
            }
            guard content.count >= 12 + 16 else {
                throw DatabaseImporterError.invalidFormat("Encrypted content too short")
            }
            let nonce = content.prefix(12)
            let tag = content.suffix(16)
            let ciphertext = content.subdata(in: 12..<(content.count - 16))
            let params = CryptParameters(nonce: Data(nonce), tag: Data(tag))
            let plaintext: Data
            do {
                plaintext = try CryptoUtils.decrypt(ciphertext, key: key, params: params, aad: Self.aad)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            guard let obj = try? JSONSerialization.jsonObject(with: plaintext) as? [String: Any] else {
                throw DatabaseImporterError.invalidFormat("Decrypted Proton payload is not JSON")
            }
            return DecryptedState(json: obj)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct DecryptedState: DatabaseImporterState {
        public let isEncrypted = false
        public let json: [String: Any]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            guard let entries = json["entries"] as? [[String: Any]] else {
                throw DatabaseImporterError.invalidFormat("Missing entries array")
            }
            for entry in entries {
                do {
                    guard let content = entry["content"] as? [String: Any],
                          let uriString = content["uri"] as? String else {
                        throw DatabaseImporterEntryException("Missing content.uri", raw: "\(entry)")
                    }
                    let name = content["name"] as? String ?? ""
                    if let comps = URLComponents(string: uriString),
                       comps.scheme?.lowercased() == "steam",
                       let host = comps.host, !host.isEmpty {
                        let secret = try Base32.decode(host)
                        let steam = try SteamInfo(secret: secret)
                        result.addEntry(VaultEntry(info: steam, name: name, issuer: "Steam"))
                    } else {
                        let info = try GoogleAuthInfo.parseUri(uriString)
                        result.addEntry(VaultEntry(info: info.info, name: name, issuer: info.issuer))
                    }
                } catch let err as DatabaseImporterEntryException {
                    result.addError(err)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(entry)"))
                }
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - GoogleAuthImporter (SQLite)

public struct GoogleAuthImporter: DatabaseImporterProtocol {
    public let name = "Google Authenticator"
    public let identifier = "google_authenticator"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        let tempURL = FileManager.default.temporaryDirectory.appendingPathComponent("ga-import-\(UUID().uuidString).sqlite")
        try data.write(to: tempURL)
        defer { try? FileManager.default.removeItem(at: tempURL) }
        let rows = try SqliteReader.readTable(from: tempURL, table: "accounts")
        return State(rows: rows)
    }

    public struct State: DatabaseImporterState {
        public let isEncrypted = false
        public let rows: [SqliteReader.Row]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for row in rows {
                let isEncryptedFlag = SqliteReader.int(row, "isencrypted", default: 0) > 0
                do {
                    if isEncryptedFlag {
                        let email = SqliteReader.string(row, "email")
                        throw DatabaseImporterEntryException("Encrypted Google Authenticator entry for \(email) cannot be imported", raw: "\(row.values)")
                    }
                    let type = SqliteReader.int(row, "type")
                    let secretStr = SqliteReader.string(row, "secret")
                    let secret = try GoogleAuthInfo.parseSecret(secretStr)
                    let otp: OtpInfo
                    switch type {
                    case 0:
                        otp = try TotpInfo(secret: secret)
                    case 1:
                        let counter = SqliteReader.int64(row, "counter")
                        otp = try HotpInfo(secret: secret, counter: counter)
                    default:
                        throw DatabaseImporterEntryException("Unsupported OTP type: \(type)", raw: "\(row.values)")
                    }
                    var name = SqliteReader.string(row, "email")
                    let parts = name.components(separatedBy: ":")
                    if parts.count == 2 {
                        name = parts[1]
                    }
                    let issuer = SqliteReader.string(row, "issuer")
                    result.addEntry(VaultEntry(info: otp, name: name, issuer: issuer))
                } catch let err as DatabaseImporterEntryException {
                    result.addError(err)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(row.values)"))
                }
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - MicrosoftAuthImporter (SQLite)

public struct MicrosoftAuthImporter: DatabaseImporterProtocol {
    public let name = "Microsoft Authenticator"
    public let identifier = "microsoft_authenticator"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        let tempURL = FileManager.default.temporaryDirectory.appendingPathComponent("ms-import-\(UUID().uuidString).sqlite")
        try data.write(to: tempURL)
        defer { try? FileManager.default.removeItem(at: tempURL) }
        let rows = try SqliteReader.readTable(from: tempURL, table: "accounts")
        return State(rows: rows)
    }

    public struct State: DatabaseImporterState {
        public let isEncrypted = false
        public let rows: [SqliteReader.Row]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for row in rows {
                let type = SqliteReader.int(row, "account_type")
                guard type == 0 || type == 1 else { continue }
                do {
                    let secret: Data
                    let digits: Int
                    if type == 0 {
                        digits = 6
                        let secretStr = SqliteReader.string(row, "oath_secret_key")
                        secret = try GoogleAuthInfo.parseSecret(secretStr)
                    } else {
                        digits = 8
                        let secretStr = SqliteReader.string(row, "oath_secret_key")
                        secret = try Base64Codec.decode(secretStr)
                    }
                    let info = try TotpInfo(secret: secret, algorithm: OtpInfo.defaultAlgorithm, digits: digits, period: TotpInfo.defaultPeriod)
                    let issuer = SqliteReader.string(row, "name")
                    let userName = SqliteReader.string(row, "username")
                    result.addEntry(VaultEntry(info: info, name: userName, issuer: issuer))
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(row.values)"))
                }
            }
            return result
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}
