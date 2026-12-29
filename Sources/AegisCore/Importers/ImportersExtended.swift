// SPDX-License-Identifier: GPL-3.0-only
//
// ImportersExtended.swift
// AegisCore
//
// Remaining Aegis database importers:
// - AndOtpImporter (plaintext JSON, encrypted new PBKDF2-SHA1, encrypted legacy SHA-256)
// - TwoFASImporter (schema v1..v4 plaintext and encrypted PBKDF2-SHA256 AES-GCM)
// - FreeOtpImporter (v1 XML + v2 Java Serialized HashMap with PBKDF2 + AES-GCM + ASN.1 nonce)
// - FreeOtpPlusImporter (JSON + internal XML delegation)
// - TotpAuthenticatorImporter (internal XML + encrypted base64 AES-CBC)
// - AuthyImporter (plain XML + encrypted PBKDF2-SHA1 AES-CBC zero IV)
// - AuthenticatorPlusImporter (ZIP encrypted with password containing Accounts.txt)
// - StratumImporter (plain JSON, encrypted Argon2id AES-GCM, legacy PBKDF2 AES-CBC, internal SQLite)

import Foundation

// MARK: - AndOtpImporter

public struct AndOtpImporter: DatabaseImporterProtocol {
    public let name = "andOTP"
    public let identifier = "andotp"

    private static let intSize = 4
    private static let nonceSize = 12
    private static let tagSize = 16
    private static let saltSize = 12

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        if let array = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            return DecryptedState(entries: array)
        }
        // andOTP has no indicator; if not JSON, assume encrypted binary
        return EncryptedState(data: data, isOldFormat: false)
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let data: Data
        public let isOldFormat: Bool

        public func decrypt(password: String) throws -> DatabaseImporterState {
            if isOldFormat {
                return try decryptOldFormat(password: password)
            }
            return try decryptNewFormat(password: password)
        }

        public func decryptNewFormat(password: String) throws -> DecryptedState {
            guard data.count >= AndOtpImporter.intSize + AndOtpImporter.saltSize + AndOtpImporter.nonceSize + AndOtpImporter.tagSize else {
                throw DatabaseImporterError.invalidFormat("andOTP encrypted file is too short")
            }
            let bytes = [UInt8](data)
            let iterations = (Int32(bytes[0]) << 24) | (Int32(bytes[1]) << 16) | (Int32(bytes[2]) << 8) | Int32(bytes[3])
            guard iterations >= 1 else {
                throw DatabaseImporterError.invalidFormat("Invalid number of iterations for PBKDF: \(iterations)")
            }
            guard iterations <= 10_000_000 else {
                throw DatabaseImporterError.invalidFormat("Unexpectedly high number of iterations: \(iterations)")
            }
            let salt = data.subdata(in: 4..<16)
            let key: Data
            do {
                key = try CryptoHelpers.pbkdf2(
                    password: Data(password.utf8),
                    salt: salt,
                    iterations: Int(iterations),
                    keyLength: 32,
                    algorithm: "PBKDF2WithHmacSHA1"
                )
            } catch {
                throw DatabaseImporterError.generic("\(error)")
            }
            return try decryptContent(key: key, offset: AndOtpImporter.intSize + AndOtpImporter.saltSize)
        }

        public func decryptOldFormat(password: String) throws -> DecryptedState {
            guard data.count >= AndOtpImporter.nonceSize + AndOtpImporter.tagSize else {
                throw DatabaseImporterError.invalidFormat("andOTP old encrypted file is too short")
            }
            let key = CryptoHelpers.sha256(Data(password.utf8))
            return try decryptContent(key: key, offset: 0)
        }

        private func decryptContent(key: Data, offset: Int) throws -> DecryptedState {
            let nonce = data.subdata(in: offset..<(offset + AndOtpImporter.nonceSize))
            let tag = data.subdata(in: (data.count - AndOtpImporter.tagSize)..<data.count)
            let ctLen = data.count - offset - AndOtpImporter.nonceSize - AndOtpImporter.tagSize
            guard ctLen >= 0 else {
                throw DatabaseImporterError.invalidFormat("Corrupted andOTP encrypted payload")
            }
            let ct = data.subdata(in: (offset + AndOtpImporter.nonceSize)..<(offset + AndOtpImporter.nonceSize + ctLen))
            let params = CryptParameters(nonce: nonce, tag: tag)
            let plain: Data
            do {
                plain = try CryptoUtils.decrypt(ct, key: key, params: params)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            guard let array = try? JSONSerialization.jsonObject(with: plain) as? [[String: Any]] else {
                throw DatabaseImporterError.invalidFormat("Decrypted andOTP payload is not a JSON array")
            }
            return DecryptedState(entries: array)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct DecryptedState: DatabaseImporterState {
        public let isEncrypted = false
        public let entries: [[String: Any]]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for obj in entries {
                do {
                    let type = (obj["type"] as? String ?? "").lowercased()
                    let algo = obj["algorithm"] as? String ?? OtpInfo.defaultAlgorithm
                    let digits = obj["digits"] as? Int ?? OtpInfo.defaultDigits
                    guard let secretStr = obj["secret"] as? String else {
                        throw DatabaseImporterEntryException("Missing secret", raw: "\(obj)")
                    }
                    let secret = try Base32.decode(secretStr)

                    let info: OtpInfo
                    switch type {
                    case "hotp":
                        let counter = (obj["counter"] as? Int64) ?? Int64((obj["counter"] as? Int) ?? 0)
                        info = try HotpInfo(secret: secret, algorithm: algo, digits: digits, counter: counter)
                    case "totp":
                        let period = obj["period"] as? Int ?? TotpInfo.defaultPeriod
                        info = try TotpInfo(secret: secret, algorithm: algo, digits: digits, period: period)
                    case "steam":
                        let period = obj["period"] as? Int ?? TotpInfo.defaultPeriod
                        info = try SteamInfo(secret: secret, algorithm: algo, digits: digits, period: period)
                    default:
                        throw DatabaseImporterEntryException("Unsupported otp type: \(type)", raw: "\(obj)")
                    }

                    var name = ""
                    var issuer = ""
                    if let issuerVal = obj["issuer"] as? String, let labelVal = obj["label"] as? String {
                        name = labelVal
                        issuer = issuerVal
                    } else if let labelVal = obj["label"] as? String {
                        let parts = labelVal.components(separatedBy: " - ")
                        if parts.count > 1 {
                            issuer = parts[0]
                            name = parts[1]
                        } else {
                            name = parts[0]
                        }
                    }
                    result.addEntry(VaultEntry(info: info, name: name, issuer: issuer))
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

// MARK: - TwoFASImporter

public struct TwoFASImporter: DatabaseImporterProtocol {
    public let name = "2FAS Authenticator"
    public let identifier = "2fas"

    private static let iterationCount = 10_000

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw DatabaseImporterError.invalidFormat("2FAS backup must be a JSON object")
        }
        guard let version = obj["schemaVersion"] as? Int else {
            throw DatabaseImporterError.invalidFormat("Missing schemaVersion")
        }
        guard version <= 4 else {
            throw DatabaseImporterError.unsupportedVersion("Unsupported schema version: \(version)")
        }
        if let encryptedString = obj["servicesEncrypted"] as? String, !encryptedString.isEmpty {
            let parts = encryptedString.components(separatedBy: ":")
            guard parts.count >= 3 else {
                throw DatabaseImporterError.invalidFormat("Unexpected format of encrypted data (parts: \(parts.count))")
            }
            let cipherData = try Base64Codec.decode(parts[0])
            let salt = try Base64Codec.decode(parts[1])
            let iv = try Base64Codec.decode(parts[2])
            return EncryptedState(data: cipherData, salt: salt, iv: iv)
        }
        guard let array = obj["services"] as? [[String: Any]] else {
            throw DatabaseImporterError.invalidFormat("Missing services array")
        }
        return DecryptedState(entries: array)
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let data: Data
        public let salt: Data
        public let iv: Data

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let key: Data
            do {
                key = try CryptoHelpers.pbkdf2(
                    password: Data(password.utf8),
                    salt: salt,
                    iterations: TwoFASImporter.iterationCount,
                    keyLength: 32,
                    algorithm: "PBKDF2WithHmacSHA256"
                )
            } catch {
                throw DatabaseImporterError.generic("\(error)")
            }
            guard data.count >= iv.count + 16 else {
                throw DatabaseImporterError.invalidFormat("Encrypted 2FAS payload too short")
            }
            let ct = data.prefix(data.count - 16)
            let tag = data.suffix(16)
            let params = CryptParameters(nonce: iv, tag: Data(tag))
            let plain: Data
            do {
                plain = try CryptoUtils.decrypt(Data(ct), key: key, params: params)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            guard let array = try? JSONSerialization.jsonObject(with: plain) as? [[String: Any]] else {
                throw DatabaseImporterError.invalidFormat("Decrypted 2FAS payload is not JSON array")
            }
            return DecryptedState(entries: array)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct DecryptedState: DatabaseImporterState {
        public let isEncrypted = false
        public let entries: [[String: Any]]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for obj in entries {
                do {
                    guard let secretStr = obj["secret"] as? String else {
                        throw DatabaseImporterEntryException("Missing secret", raw: "\(obj)")
                    }
                    let secret = try GoogleAuthInfo.parseSecret(secretStr)
                    let infoObj = obj["otp"] as? [String: Any] ?? [:]
                    var issuer = obj["name"] as? String ?? ""
                    if issuer.isEmpty {
                        issuer = infoObj["issuer"] as? String ?? ""
                    }
                    let name = infoObj["account"] as? String ?? ""
                    let digits = infoObj["digits"] as? Int ?? TotpInfo.defaultDigits
                    let algorithm = infoObj["algorithm"] as? String ?? OtpInfo.defaultAlgorithm

                    let otp: OtpInfo
                    let tokenType = infoObj["tokenType"] as? String
                    if tokenType == nil || tokenType == "TOTP" {
                        let period = infoObj["period"] as? Int ?? TotpInfo.defaultPeriod
                        otp = try TotpInfo(secret: secret, algorithm: algorithm, digits: digits, period: period)
                    } else if tokenType == "HOTP" {
                        let counter = (infoObj["counter"] as? Int64) ?? Int64((infoObj["counter"] as? Int) ?? 0)
                        otp = try HotpInfo(secret: secret, algorithm: algorithm, digits: digits, counter: counter)
                    } else if tokenType == "STEAM" {
                        let period = infoObj["period"] as? Int ?? TotpInfo.defaultPeriod
                        otp = try SteamInfo(secret: secret, algorithm: algorithm, digits: digits, period: period)
                    } else {
                        throw DatabaseImporterEntryException("Unrecognized tokenType: \(tokenType ?? "")", raw: "\(obj)")
                    }
                    result.addEntry(VaultEntry(info: otp, name: name, issuer: issuer))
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

// MARK: - FreeOtpImporter (v1 XML + v2 Serialized HashMap)

public struct FreeOtpImporter: DatabaseImporterProtocol {
    public let name = "FreeOTP"
    public let identifier = "freeotp"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        guard data.count >= 2 else {
            throw DatabaseImporterError.invalidFormat("File too short")
        }
        let magic = (UInt16(data[0]) << 8) | UInt16(data[1])
        if magic == SerializedHashMapParser.magic {
            let entries = try SerializedHashMapParser.parse(data)
            guard let mkStr = entries["masterKey"],
                  let mkObj = try? JSONSerialization.jsonObject(with: Data(mkStr.utf8)) as? [String: Any] else {
                throw DatabaseImporterError.invalidFormat("Missing masterKey in FreeOTP v2 backup")
            }
            return try EncryptedState(masterKeyObj: mkObj, entries: entries)
        }
        return try readV1(data: data)
    }

    static func toBytes(_ value: Any?) throws -> Data {
        guard let arr = value as? [Any] else {
            throw DatabaseImporterError.invalidFormat("Expected byte array")
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(arr.count)
        for item in arr {
            let intVal: Int
            if let n = item as? Int {
                intVal = n
            } else if let n = item as? Int64 {
                intVal = Int(n)
            } else if let n = item as? NSNumber {
                intVal = n.intValue
            } else {
                throw DatabaseImporterError.invalidFormat("Invalid byte value")
            }
            bytes.append(UInt8(truncatingIfNeeded: intVal))
        }
        return Data(bytes)
    }

    private func readV1(data: Data) throws -> DatabaseImporterState {
        let xmlEntries = try PreferenceParser.parse(data: data)
        var objs: [[String: Any]] = []
        for entry in xmlEntries where entry.name != "tokenOrder" {
            if let obj = try? JSONSerialization.jsonObject(with: Data(entry.value.utf8)) as? [String: Any] {
                objs.append(obj)
            }
        }
        return DecryptedStateV1(entries: objs)
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let mkAlgo: String
        public let mkCipher: String
        public let mkCipherText: Data
        public let mkParameters: Data
        public let mkToken: Data
        public let mkSalt: Data
        public let mkIterations: Int
        public let entries: [String: String]

        public init(masterKeyObj mkObj: [String: Any], entries: [String: String]) throws {
            guard let algo = mkObj["mAlgorithm"] as? String else {
                throw DatabaseImporterError.invalidFormat("Missing mAlgorithm")
            }
            guard algo == "PBKDF2withHmacSHA1" || algo == "PBKDF2withHmacSHA512" else {
                throw DatabaseImporterError.invalidFormat("Unexpected master key KDF: \(algo)")
            }
            guard let keyObj = mkObj["mEncryptedKey"] as? [String: Any],
                  let cipher = keyObj["mCipher"] as? String else {
                throw DatabaseImporterError.invalidFormat("Missing mEncryptedKey")
            }
            guard cipher == "AES/GCM/NoPadding" else {
                throw DatabaseImporterError.invalidFormat("Unexpected master key cipher: \(cipher)")
            }
            self.mkAlgo = algo
            self.mkCipher = cipher
            self.mkCipherText = try FreeOtpImporter.toBytes(keyObj["mCipherText"])
            self.mkParameters = try FreeOtpImporter.toBytes(keyObj["mParameters"])
            self.mkToken = Data((keyObj["mToken"] as? String ?? "").utf8)
            self.mkSalt = try FreeOtpImporter.toBytes(mkObj["mSalt"])
            self.mkIterations = mkObj["mIterations"] as? Int ?? 0
            self.entries = entries
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let passKey: Data
            do {
                passKey = try CryptoHelpers.pbkdf2(
                    password: Data(password.utf8),
                    salt: mkSalt,
                    iterations: mkIterations,
                    keyLength: 32,
                    algorithm: mkAlgo
                )
            } catch {
                throw DatabaseImporterError.generic("\(error)")
            }
            let nonce: Data
            do {
                nonce = try ASN1Parser.parseNonce(from: mkParameters)
            } catch {
                throw DatabaseImporterError.invalidFormat("\(error)")
            }
            guard mkCipherText.count >= 16 else {
                throw DatabaseImporterError.invalidFormat("Master key ciphertext too short")
            }
            let ct = mkCipherText.prefix(mkCipherText.count - 16)
            let tag = mkCipherText.suffix(16)
            let params = CryptParameters(nonce: nonce, tag: Data(tag))
            let masterKey: Data
            do {
                masterKey = try CryptoUtils.decrypt(Data(ct), key: passKey, params: params, aad: mkToken)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            return DecryptedStateV2(entries: entries, masterKey: masterKey)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct DecryptedStateV2: DatabaseImporterState {
        public let isEncrypted = false
        public let entries: [String: String]
        public let masterKey: Data

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for (key, value) in entries {
                if key.hasSuffix("-token") || key == "masterKey" { continue }
                let tokenKey = "\(key)-token"
                guard let tokenStr = entries[tokenKey],
                      let encObj = try? JSONSerialization.jsonObject(with: Data(value.utf8)) as? [String: Any],
                      var tokenObj = try? JSONSerialization.jsonObject(with: Data(tokenStr.utf8)) as? [String: Any] else {
                    continue
                }
                do {
                    guard let keyStr = encObj["key"] as? String,
                          let keyObj = try? JSONSerialization.jsonObject(with: Data(keyStr.utf8)) as? [String: Any] else {
                        throw DatabaseImporterEntryException("Malformed encrypted token", raw: tokenStr)
                    }
                    guard let cipherName = keyObj["mCipher"] as? String, cipherName == "AES/GCM/NoPadding" else {
                        throw DatabaseImporterEntryException("Unexpected cipher", raw: tokenStr)
                    }
                    let cipherText = try Self.toBytes(keyObj["mCipherText"])
                    let parameters = try Self.toBytes(keyObj["mParameters"])
                    let token = Data((keyObj["mToken"] as? String ?? "").utf8)
                    let nonce = try ASN1Parser.parseNonce(from: parameters)
                    let ct = cipherText.prefix(cipherText.count - 16)
                    let tag = cipherText.suffix(16)
                    let params = CryptParameters(nonce: nonce, tag: Data(tag))
                    let secretBytes = try CryptoUtils.decrypt(Data(ct), key: masterKey, params: params, aad: token)
                    // Convert Data bytes to signed byte array matching FreeOTP secret representation
                    let signedArray: [Int] = secretBytes.map { Int(Int8(bitPattern: $0)) }
                    tokenObj["secret"] = signedArray
                    result.addEntry(try DecryptedStateV1.convertEntry(tokenObj))
                } catch let err as DatabaseImporterEntryException {
                    result.addError(err)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: tokenStr))
                }
            }
            return result
        }

        private static func toBytes(_ value: Any?) throws -> Data {
            guard let arr = value as? [Any] else {
                throw DatabaseImporterError.invalidFormat("Expected byte array")
            }
            var bytes: [UInt8] = []
            bytes.reserveCapacity(arr.count)
            for item in arr {
                let intVal: Int
                if let n = item as? Int {
                    intVal = n
                } else if let n = item as? Int64 {
                    intVal = Int(n)
                } else if let n = item as? NSNumber {
                    intVal = n.intValue
                } else {
                    throw DatabaseImporterError.invalidFormat("Invalid byte value")
                }
                bytes.append(UInt8(truncatingIfNeeded: intVal))
            }
            return Data(bytes)
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }

    public struct DecryptedStateV1: DatabaseImporterState {
        public let isEncrypted = false
        public let entries: [[String: Any]]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for obj in entries {
                do {
                    result.addEntry(try Self.convertEntry(obj))
                } catch let err as DatabaseImporterEntryException {
                    result.addError(err)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(obj)"))
                }
            }
            return result
        }

        public static func convertEntry(_ obj: [String: Any]) throws -> VaultEntry {
            do {
                let type = (obj["type"] as? String ?? "").lowercased()
                let algo = obj["algo"] as? String ?? OtpInfo.defaultAlgorithm
                let digits = obj["digits"] as? Int ?? OtpInfo.defaultDigits
                guard let secretArr = obj["secret"] as? [Any] else {
                    throw DatabaseImporterEntryException("Missing secret", raw: "\(obj)")
                }
                var secretBytes = [UInt8]()
                for item in secretArr {
                    if let n = item as? Int {
                        secretBytes.append(UInt8(truncatingIfNeeded: n))
                    } else if let n = item as? Int64 {
                        secretBytes.append(UInt8(truncatingIfNeeded: n))
                    } else if let n = item as? NSNumber {
                        secretBytes.append(UInt8(truncatingIfNeeded: n.intValue))
                    }
                }
                let secret = Data(secretBytes)
                let issuer = obj["issuerExt"] as? String ?? ""
                let name = obj["label"] as? String ?? ""

                let info: OtpInfo
                switch type {
                case "totp":
                    let period = obj["period"] as? Int ?? TotpInfo.defaultPeriod
                    if issuer == "Steam" {
                        info = try SteamInfo(secret: secret, algorithm: algo, digits: digits, period: period)
                    } else {
                        info = try TotpInfo(secret: secret, algorithm: algo, digits: digits, period: period)
                    }
                case "hotp":
                    let counter = (obj["counter"] as? Int64) ?? Int64((obj["counter"] as? Int) ?? 0)
                    info = try HotpInfo(secret: secret, algorithm: algo, digits: digits, counter: counter)
                default:
                    throw DatabaseImporterEntryException("Unsupported otp type: \(type)", raw: "\(obj)")
                }
                return VaultEntry(info: info, name: name, issuer: issuer)
            } catch let err as DatabaseImporterEntryException {
                throw err
            } catch {
                throw DatabaseImporterEntryException("\(error)", raw: "\(obj)")
            }
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - FreeOtpPlusImporter

public struct FreeOtpPlusImporter: DatabaseImporterProtocol {
    public let name = "FreeOTP+"
    public let identifier = "freeotp_plus"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        if isInternal {
            return try FreeOtpImporter().read(data: data, isInternal: true)
        }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let array = obj["tokens"] as? [[String: Any]] else {
            throw DatabaseImporterError.invalidFormat("Expected JSON object with tokens array")
        }
        return FreeOtpImporter.DecryptedStateV1(entries: array)
    }
}

// MARK: - TotpAuthenticatorImporter

public struct TotpAuthenticatorImporter: DatabaseImporterProtocol {
    public let name = "TOTP Authenticator"
    public let identifier = "totp_authenticator"

    private static let prefKey = "STATIC_TOTP_CODES_LIST"
    private static let defaultPassword = "TotpAuthenticator"
    private static let zeroIV = Data(repeating: 0, count: 16)

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        if isInternal {
            let xmlEntries = try PreferenceParser.parse(data: data)
            guard let entry = xmlEntries.first(where: { $0.name == Self.prefKey }) else {
                throw DatabaseImporterError.invalidFormat("Key \(Self.prefKey) not found")
            }
            let objs = try Self.parseJSONArray(entry.value)
            return DecryptedState(entries: objs)
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw DatabaseImporterError.invalidFormat("Invalid UTF-8")
        }
        let cipherText = try Base64Codec.decode(text)
        return EncryptedState(data: cipherText)
    }

    private static func parseJSONArray(_ jsonString: String) throws -> [[String: Any]] {
        guard let array = try JSONSerialization.jsonObject(with: Data(jsonString.utf8)) as? [[String: Any]] else {
            throw DatabaseImporterError.invalidFormat("Expected JSON array")
        }
        return array
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let data: Data

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let key = CryptoHelpers.sha256(Data(password.utf8))
            let plain: Data
            do {
                plain = try CryptoHelpers.aesCBCDecrypt(data, key: key, iv: TotpAuthenticatorImporter.zeroIV)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            guard let obj = try? JSONSerialization.jsonObject(with: plain) as? [String: Any],
                  let firstKey = obj.keys.sorted().first,
                  let arrayStr = obj[firstKey] as? String else {
                throw DatabaseImporterError.invalidFormat("Malformed decrypted TOTP Authenticator JSON")
            }
            let entries = try TotpAuthenticatorImporter.parseJSONArray(arrayStr)
            return DecryptedState(entries: entries)
        }

        /// Convenience helper matching `TotpAuthenticatorImporter.PASSWORD` static fallback.
        public func decryptDefaultPassword() throws -> DatabaseImporterState {
            try decrypt(password: TotpAuthenticatorImporter.defaultPassword)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct DecryptedState: DatabaseImporterState {
        public let isEncrypted = false
        public let entries: [[String: Any]]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for obj in entries {
                do {
                    guard let base = obj["base"] as? Int,
                          let keyStr = obj["key"] as? String else {
                        throw DatabaseImporterEntryException("Missing base or key", raw: "\(obj)")
                    }
                    let secret: Data
                    switch base {
                    case 16: secret = try Hex.decode(keyStr)
                    case 32: secret = try Base32.decode(keyStr)
                    case 64: secret = try Base64Codec.decode(keyStr)
                    default:
                        throw DatabaseImporterEntryException("Unsupported secret encoding: base \(base)", raw: "\(obj)")
                    }
                    let info = try TotpInfo(secret: secret)
                    let name = obj["name"] as? String ?? ""
                    let issuer = obj["issuer"] as? String ?? ""
                    result.addEntry(VaultEntry(info: info, name: name, issuer: issuer))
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

// MARK: - AuthyImporter

public struct AuthyImporter: DatabaseImporterProtocol {
    public let name = "Authy"
    public let identifier = "authy"

    private static let authFilename = "com.authy.storage.tokens.authenticator"
    private static let authyFilename = "com.authy.storage.tokens.authy"
    private static let iterations = 1000
    private static let zeroIV = Data(repeating: 0, count: 16)

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        let xmlEntries = try PreferenceParser.parse(data: data)
        let targetKey = "\(Self.authFilename).key"
        let altKey = "\(Self.authyFilename).key"

        var array: [[String: Any]] = []
        if let entry = xmlEntries.first(where: { $0.name == targetKey || $0.name == altKey }),
           let parsed = try JSONSerialization.jsonObject(with: Data(entry.value.utf8)) as? [[String: Any]] {
            array = parsed
        }

        // Check if any entry is missing both decryptedSecret and secretSeed
        for obj in array {
            if obj["decryptedSecret"] == nil && obj["secretSeed"] == nil {
                return EncryptedState(array: array)
            }
        }
        return DecryptedState(array: array)
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let array: [[String: Any]]

        public func decrypt(password: String) throws -> DatabaseImporterState {
            var decryptedArray: [[String: Any]] = []
            for var obj in array {
                if let encB64 = obj["encryptedSecret"] as? String,
                   let saltStr = obj["salt"] as? String {
                    let encryptedSecret = try Base64Codec.decode(encB64)
                    let salt = Data(saltStr.utf8)
                    let key: Data
                    do {
                        key = try CryptoHelpers.pbkdf2(
                            password: Data(password.utf8),
                            salt: salt,
                            iterations: AuthyImporter.iterations,
                            keyLength: 32,
                            algorithm: "PBKDF2WithHmacSHA1"
                        )
                        let plain = try CryptoHelpers.aesCBCDecrypt(encryptedSecret, key: key, iv: AuthyImporter.zeroIV)
                        guard let decryptedSecret = String(data: plain, encoding: .utf8) else {
                            throw DatabaseImporterError.decryptionFailed
                        }
                        obj.removeValue(forKey: "encryptedSecret")
                        obj.removeValue(forKey: "salt")
                        obj["decryptedSecret"] = decryptedSecret
                    } catch {
                        throw DatabaseImporterError.decryptionFailed
                    }
                }
                decryptedArray.append(obj)
            }
            return DecryptedState(array: decryptedArray)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct DecryptedState: DatabaseImporterState {
        public let isEncrypted = false
        public let array: [[String: Any]]

        public func convert() throws -> DatabaseImporterResult {
            var result = DatabaseImporterResult()
            for entry in array {
                do {
                    result.addEntry(try Self.convertEntry(entry))
                } catch let err as DatabaseImporterEntryException {
                    result.addError(err)
                } catch {
                    result.addError(DatabaseImporterEntryException("\(error)", raw: "\(entry)"))
                }
            }
            return result
        }

        private static func convertEntry(_ entry: [String: Any]) throws -> VaultEntry {
            do {
                var originalName: String? = entry["originalName"] as? String
                var originalIssuer: String? = entry["originalIssuer"] as? String
                let accountType = entry["accountType"] as? String ?? ""
                var name = entry["name"] as? String ?? ""
                let isAuthy = entry["secretSeed"] != nil

                let secret: Data
                if isAuthy {
                    guard let seed = entry["secretSeed"] as? String else {
                        throw DatabaseImporterEntryException("Missing secretSeed", raw: "\(entry)")
                    }
                    secret = try Hex.decode(seed)
                } else {
                    guard let dec = entry["decryptedSecret"] as? String else {
                        throw DatabaseImporterEntryException("Missing decryptedSecret", raw: "\(entry)")
                    }
                    secret = try Base32.decode(dec)
                }

                let digits = entry["digits"] as? Int ?? TotpInfo.defaultDigits
                let info = try TotpInfo(
                    secret: secret,
                    algorithm: OtpInfo.defaultAlgorithm,
                    digits: digits,
                    period: isAuthy ? 10 : TotpInfo.defaultPeriod
                )

                let issuer: String
                if !isAuthy {
                    var separator = ""
                    if let oi = originalIssuer, !oi.isEmpty {
                        issuer = oi
                    } else if let on = originalName, let colon = on.firstIndex(of: ":") {
                        issuer = String(on[..<colon])
                        separator = ":"
                    } else if let dashRange = name.range(of: " - ") {
                        issuer = String(name[..<dashRange.lowerBound])
                        separator = " - "
                    } else {
                        issuer = accountType.isEmpty ? "" : accountType.prefix(1).uppercased() + accountType.dropFirst()
                    }
                    if !issuer.isEmpty {
                        name = name.replacingOccurrences(of: issuer + separator, with: "")
                    }
                } else {
                    issuer = name
                    name = ""
                }
                if name.hasPrefix(": ") {
                    name = String(name.dropFirst(2))
                }
                originalName = nil
                originalIssuer = nil
                return VaultEntry(info: info, name: name, issuer: issuer)
            } catch let err as DatabaseImporterEntryException {
                throw err
            } catch {
                throw DatabaseImporterEntryException("\(error)", raw: "\(entry)")
            }
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}

// MARK: - AuthenticatorPlusImporter

public struct AuthenticatorPlusImporter: DatabaseImporterProtocol {
    public let name = "Authenticator Plus"
    public let identifier = "authenticator_plus"

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        EncryptedState(zipData: data)
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let zipData: Data

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let entries: [String: Data]
            do {
                entries = try ZipArchiveReader.extractAll(from: zipData, password: password)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            guard let accountsData = entries["Accounts.txt"] else {
                throw DatabaseImporterError.invalidFormat("Accounts.txt not found in archive")
            }
            return try GoogleAuthUriImporter().read(data: accountsData, isInternal: false)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }
}

// MARK: - StratumImporter (Authenticator Pro / Stratum)

public struct StratumImporter: DatabaseImporterProtocol {
    public let name = "Stratum / Authenticator Pro"
    public let identifier = "stratum"

    private static let header = "AUTHENTICATORPRO"
    private static let headerLegacy = "AuthenticatorPro"
    private static let algorithms = ["SHA1", "SHA256", "SHA512"]

    public init() {}

    public func read(data: Data, isInternal: Bool = false) throws -> DatabaseImporterState {
        if isInternal {
            let tempURL = FileManager.default.temporaryDirectory.appendingPathComponent("strat-import-\(UUID().uuidString).db")
            try data.write(to: tempURL)
            defer { try? FileManager.default.removeItem(at: tempURL) }
            let rows = try SqliteReader.readTable(from: tempURL, table: "authenticator")
            return SqlState(rows: rows)
        }
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return JsonState(obj: obj)
        }
        return try readEncrypted(data: data)
    }

    private func readEncrypted(data: Data) throws -> DatabaseImporterState {
        let headerBytes = Array(Self.header.utf8)
        guard data.count >= headerBytes.count else {
            throw DatabaseImporterError.invalidFormat("File too short for Stratum header")
        }
        let headStr = String(data: data.prefix(Self.header.count), encoding: .utf8) ?? ""
        if headStr == Self.header {
            guard data.count >= 16 + 16 + 12 + 16 else {
                throw DatabaseImporterError.invalidFormat("Truncated Stratum encrypted file")
            }
            let salt = data.subdata(in: 16..<32)
            let iv = data.subdata(in: 32..<44)
            let ciphertext = data.subdata(in: 44..<data.count)
            return EncryptedState(salt: salt, iv: iv, data: ciphertext)
        } else if headStr == Self.headerLegacy {
            guard data.count >= 16 + 20 + 16 + 16 else {
                throw DatabaseImporterError.invalidFormat("Truncated legacy Stratum encrypted file")
            }
            let salt = data.subdata(in: 16..<36)
            let iv = data.subdata(in: 36..<52)
            let ciphertext = data.subdata(in: 52..<data.count)
            return LegacyEncryptedState(salt: salt, iv: iv, data: ciphertext)
        }
        throw DatabaseImporterError.invalidFormat("Invalid Stratum file header")
    }

    public static func parseOtpInfo(type: Int, secret: Data, algoIndex: Int, digits: Int, period: Int, counter: Int64) throws -> OtpInfo {
        guard algoIndex >= 0 && algoIndex < algorithms.count else {
            throw DatabaseImporterEntryException("Invalid algorithm index: \(algoIndex)")
        }
        let algo = algorithms[algoIndex]
        switch type {
        case 1:
            return try HotpInfo(secret: secret, algorithm: algo, digits: digits, counter: counter)
        case 2:
            return try TotpInfo(secret: secret, algorithm: algo, digits: digits, period: period)
        case 4:
            return try SteamInfo(secret: secret, algorithm: algo, digits: digits, period: period)
        default:
            throw DatabaseImporterEntryException("Unsupported otp type: \(type)")
        }
    }

    public struct EncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let salt: Data
        public let iv: Data
        public let data: Data

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let key: Data
            do {
                key = try CryptoHelpers.argon2(
                    password: Data(password.utf8),
                    salt: salt,
                    memoryKB: 65536,
                    iterations: 3,
                    parallelism: 4,
                    tagLength: 32,
                    type: .id,
                    version: 0x13
                )
            } catch {
                throw DatabaseImporterError.generic("\(error)")
            }
            guard data.count >= 16 else {
                throw DatabaseImporterError.invalidFormat("Stratum ciphertext too short")
            }
            let ct = data.prefix(data.count - 16)
            let tag = data.suffix(16)
            let params = CryptParameters(nonce: iv, tag: Data(tag))
            let plain: Data
            do {
                plain = try CryptoUtils.decrypt(Data(ct), key: key, params: params)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            guard let obj = try? JSONSerialization.jsonObject(with: plain) as? [String: Any] else {
                throw DatabaseImporterError.invalidFormat("Decrypted Stratum payload is not JSON")
            }
            return JsonState(obj: obj)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct LegacyEncryptedState: DatabaseImporterState {
        public let isEncrypted = true
        public let salt: Data
        public let iv: Data
        public let data: Data

        public func decrypt(password: String) throws -> DatabaseImporterState {
            let key: Data
            do {
                key = try CryptoHelpers.pbkdf2(
                    password: Data(password.utf8),
                    salt: salt,
                    iterations: 64000,
                    keyLength: 32,
                    algorithm: "PBKDF2WithHmacSHA1"
                )
            } catch {
                throw DatabaseImporterError.generic("\(error)")
            }
            let plain: Data
            do {
                plain = try CryptoHelpers.aesCBCDecrypt(data, key: key, iv: iv)
            } catch {
                throw DatabaseImporterError.decryptionFailed
            }
            guard let obj = try? JSONSerialization.jsonObject(with: plain) as? [String: Any] else {
                throw DatabaseImporterError.invalidFormat("Decrypted Stratum payload is not JSON")
            }
            return JsonState(obj: obj)
        }

        public func convert() throws -> DatabaseImporterResult {
            throw DatabaseImporterError.encryptedRequiresPassword
        }
    }

    public struct JsonState: DatabaseImporterState {
        public let isEncrypted = false
        public let obj: [String: Any]

        public func convert() throws -> DatabaseImporterResult {
            var res = DatabaseImporterResult()
            guard let array = obj["Authenticators"] as? [[String: Any]] else {
                throw DatabaseImporterError.invalidFormat("Missing Authenticators array")
            }
            for item in array {
                do {
                    guard let type = item["Type"] as? Int,
                          let issuer = item["Issuer"] as? String,
                          let secretStr = item["Secret"] as? String else {
                        throw DatabaseImporterEntryException("Missing required fields", raw: "\(item)")
                    }
                    let username: String
                    if let u = item["Username"] as? String {
                        username = u
                    } else {
                        username = ""
                    }
                    let secret = try Base32.decode(secretStr)
                    let algoIdx = item["Algorithm"] as? Int ?? 0
                    let digits = item["Digits"] as? Int ?? 6
                    let period = item["Period"] as? Int ?? 30
                    let counter = (item["Counter"] as? Int64) ?? Int64((item["Counter"] as? Int) ?? 0)
                    let info = try StratumImporter.parseOtpInfo(
                        type: type,
                        secret: secret,
                        algoIndex: algoIdx,
                        digits: digits,
                        period: period,
                        counter: counter
                    )
                    res.addEntry(VaultEntry(info: info, name: username, issuer: issuer))
                } catch let err as DatabaseImporterEntryException {
                    res.addError(err)
                } catch {
                    res.addError(DatabaseImporterEntryException("\(error)", raw: "\(item)"))
                }
            }
            return res
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }

    public struct SqlState: DatabaseImporterState {
        public let isEncrypted = false
        public let rows: [SqliteReader.Row]

        public func convert() throws -> DatabaseImporterResult {
            var res = DatabaseImporterResult()
            for row in rows {
                do {
                    let type = SqliteReader.int(row, "type")
                    let issuer = SqliteReader.string(row, "issuer")
                    let username = SqliteReader.string(row, "username")
                    let secretStr = SqliteReader.string(row, "secret")
                    let algoIdx = SqliteReader.int(row, "algorithm")
                    let digits = SqliteReader.int(row, "digits", default: 6)
                    let period = SqliteReader.int(row, "period", default: 30)
                    let counter = SqliteReader.int64(row, "counter", default: 0)
                    let secret = try Base32.decode(secretStr)
                    let info = try StratumImporter.parseOtpInfo(
                        type: type,
                        secret: secret,
                        algoIndex: algoIdx,
                        digits: digits,
                        period: period,
                        counter: counter
                    )
                    res.addEntry(VaultEntry(info: info, name: username, issuer: issuer))
                } catch let err as DatabaseImporterEntryException {
                    res.addError(err)
                } catch {
                    res.addError(DatabaseImporterEntryException("\(error)", raw: "\(row.values)"))
                }
            }
            return res
        }

        public func decrypt(password: String) throws -> DatabaseImporterState {
            throw DatabaseImporterError.invalidFormat("Not encrypted")
        }
    }
}
