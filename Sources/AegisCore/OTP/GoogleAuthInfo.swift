// SPDX-License-Identifier: GPL-3.0-only
//
// GoogleAuthInfo.swift
// AegisCore
//
// Faithful Swift port of Aegis `otp/GoogleAuthInfo.java` and `proto/google_auth.proto`:
// - `otpauth://` and `motp://` URI parsing and serialization
// - `otpauth-migration://offline?data=...` Google Authenticator protobuf wire codec
// - Batch validation helpers

import Foundation

public enum GoogleAuthInfoError: Error, Equatable, LocalizedError {
    case badURIFormat(String)
    case unsupportedProtocol(String?)
    case missingParameter(String)
    case badSecret(String)
    case emptySecret
    case unsupportedType(String)
    case unsupportedDigits(Int)
    case unsupportedAlgorithm(Int)
    case unsupportedBatch
    case encoding(String)
    case otpInfo(String)

    public var errorDescription: String? {
        switch self {
        case .badURIFormat(let s): return "Bad URI format: \(s)"
        case .unsupportedProtocol(let s): return "Unsupported protocol: \(s ?? "nil")"
        case .missingParameter(let p): return "Parameter '\(p)' is not present"
        case .badSecret(let msg): return "Bad secret: \(msg)"
        case .emptySecret: return "Secret is empty"
        case .unsupportedType(let t): return "Unsupported OTP type: \(t)"
        case .unsupportedDigits(let d): return "Unsupported digits: \(d)"
        case .unsupportedAlgorithm(let a): return "Unsupported hash algorithm: \(a)"
        case .unsupportedBatch: return "Export list contains entries from different batches"
        case .encoding(let msg): return msg
        case .otpInfo(let msg): return msg
        }
    }
}

/// Transferable URI representation matching `otp/Transferable.java`.
public protocol Transferable {
    func getUri() throws -> URL
}

/// Parsed or constructed `otpauth://` entry matching `otp/GoogleAuthInfo.java`.
public struct GoogleAuthInfo: Transferable, Equatable {
    public static let scheme = "otpauth"
    public static let schemeExport = "otpauth-migration"

    public let info: OtpInfo
    public let accountName: String
    public let issuer: String

    public init(info: OtpInfo, accountName: String, issuer: String) {
        self.info = info
        self.accountName = accountName
        self.issuer = issuer
    }

    /// Decodes a Base32 secret while tolerating whitespace and dashes (matches `parseSecret`).
    public static func parseSecret(_ input: String) throws -> Data {
        let cleaned = input
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: " ", with: "")
        do {
            return try Base32.decode(cleaned)
        } catch {
            throw GoogleAuthInfoError.badSecret("\(error)")
        }
    }

    /// Parses an `otpauth://` or `motp://` URI string.
    public static func parseUri(_ string: String) throws -> GoogleAuthInfo {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased() else {
            throw GoogleAuthInfoError.badURIFormat(trimmed)
        }
        return try parseUri(components, original: trimmed)
    }

    public static func parseUri(_ components: URLComponents, original: String? = nil) throws -> GoogleAuthInfo {
        guard let scheme = components.scheme?.lowercased() else {
            throw GoogleAuthInfoError.unsupportedProtocol(nil)
        }
        guard scheme == scheme || scheme == MotpInfo.scheme else {
            throw GoogleAuthInfoError.unsupportedProtocol(scheme)
        }

        let queryItems = components.queryItems ?? []
        func param(_ name: String) -> String? {
            queryItems.first(where: { $0.name.lowercased() == name.lowercased() })?.value
        }

        guard let encodedSecret = param("secret") else {
            throw GoogleAuthInfoError.missingParameter("secret")
        }

        let secret: Data
        if scheme == MotpInfo.scheme {
            do {
                secret = try Hex.decode(encodedSecret)
            } catch {
                throw GoogleAuthInfoError.badSecret("\(error)")
            }
        } else {
            secret = try parseSecret(encodedSecret)
        }

        guard !secret.isEmpty else {
            throw GoogleAuthInfoError.emptySecret
        }

        var info: OtpInfo
        var issuer = ""
        let type: String
        if scheme == MotpInfo.scheme {
            type = MotpInfo.motpId
        } else {
            guard let host = components.host, !host.isEmpty else {
                throw GoogleAuthInfoError.badURIFormat(original ?? components.string ?? "")
            }
            type = host.lowercased()
        }

        do {
            switch type {
            case "totp":
                let totpInfo = try TotpInfo(secret: secret)
                if let periodStr = param("period") {
                    guard let period = Int(periodStr) else {
                        throw GoogleAuthInfoError.badURIFormat("Invalid period: \(periodStr)")
                    }
                    try totpInfo.setPeriod(period)
                }
                info = totpInfo
            case "steam":
                let steamInfo = try SteamInfo(secret: secret)
                if let periodStr = param("period") {
                    guard let period = Int(periodStr) else {
                        throw GoogleAuthInfoError.badURIFormat("Invalid period: \(periodStr)")
                    }
                    try steamInfo.setPeriod(period)
                }
                info = steamInfo
            case "hotp":
                let hotpInfo = try HotpInfo(secret: secret)
                guard let counterStr = param("counter") else {
                    throw GoogleAuthInfoError.missingParameter("counter")
                }
                guard let counter = Int64(counterStr) else {
                    throw GoogleAuthInfoError.badURIFormat("Invalid counter: \(counterStr)")
                }
                try hotpInfo.setCounter(counter)
                info = hotpInfo
            case YandexInfo.hostId:
                var pin: String? = nil
                if let pinParam = param("pin") {
                    let pinBytes = try parseSecret(pinParam)
                    pin = String(data: pinBytes, encoding: .utf8) ?? ""
                }
                let yandex = try YandexInfo(secret: secret, pin: pin)
                info = yandex
                issuer = yandex.displayType
            case MotpInfo.motpId:
                info = try MotpInfo(secret: secret)
            default:
                throw GoogleAuthInfoError.unsupportedType(type)
            }
        } catch let err as GoogleAuthInfoError {
            throw err
        } catch let err as EncodingError {
            throw GoogleAuthInfoError.badSecret("\(err)")
        } catch {
            throw GoogleAuthInfoError.otpInfo("\(error)")
        }

        // Label extraction from percent-decoded path
        var label = ""
        if let rawPath = components.percentEncodedPath as String?, !rawPath.isEmpty {
            let withoutSlash = rawPath.hasPrefix("/") ? String(rawPath.dropFirst()) : rawPath
            label = withoutSlash.removingPercentEncoding ?? withoutSlash
        }

        let accountName: String
        if label.contains(":") {
            let parts = label.components(separatedBy: ":")
            if parts.count == 2 {
                issuer = parts[0]
                accountName = parts[1]
            } else {
                accountName = label
            }
        } else {
            if issuer.isEmpty {
                issuer = param("issuer") ?? ""
            }
            accountName = label
        }

        // Apply optional algorithm and digits overrides
        do {
            if let algo = param("algorithm"), !algo.isEmpty {
                try info.setAlgorithm(algo)
            }
            if let digitsStr = param("digits"), !digitsStr.isEmpty {
                guard let digits = Int(digitsStr) else {
                    throw GoogleAuthInfoError.badURIFormat("Invalid digits: \(digitsStr)")
                }
                try info.setDigits(digits)
            }
        } catch let err as GoogleAuthInfoError {
            throw err
        } catch {
            throw GoogleAuthInfoError.otpInfo("\(error)")
        }

        return GoogleAuthInfo(info: info, accountName: accountName, issuer: issuer)
    }

    /// Serializes this entry back into an `otpauth://` or `motp://` URI matching `getUri()`.
    public func getUri() throws -> URL {
        var components = URLComponents()

        if let motp = info as? MotpInfo {
            components.scheme = MotpInfo.scheme
            var items: [URLQueryItem] = [
                URLQueryItem(name: "secret", value: Hex.encode(motp.secret))
            ]
            if let pin = motp.pin, !pin.isEmpty {
                items.append(URLQueryItem(name: "pin", value: pin))
            }
            components.queryItems = items
        } else {
            components.scheme = Self.scheme

            if let totp = info as? TotpInfo {
                if info is SteamInfo {
                    components.host = "steam"
                } else if info is YandexInfo {
                    components.host = YandexInfo.hostId
                } else {
                    components.host = "totp"
                }
                _ = totp
            } else if let hotp = info as? HotpInfo {
                components.host = "hotp"
                let counterItem = URLQueryItem(name: "counter", value: String(hotp.counter))
                let periodItems: [URLQueryItem] = [counterItem]
                components.queryItems = periodItems
            } else {
                throw GoogleAuthInfoError.unsupportedType(info.typeId)
            }

            var items = components.queryItems ?? []
            if let totp = info as? TotpInfo {
                items.insert(URLQueryItem(name: "period", value: String(totp.period)), at: 0)
            }
            items.append(URLQueryItem(name: "digits", value: String(info.digits)))
            items.append(URLQueryItem(name: "algorithm", value: info.algorithm))
            items.append(URLQueryItem(name: "secret", value: Base32.encode(info.secret)))

            if let yandex = info as? YandexInfo, let pin = yandex.pin, !pin.isEmpty {
                items.append(URLQueryItem(name: "pin", value: Base32.encode(pin)))
            }
            components.queryItems = items
        }

        if !issuer.isEmpty {
            let label = "\(issuer):\(accountName)"
            components.percentEncodedPath = "/" + (label.addingPercentEncoding(withAllowedCharacters: Self.pathAllowed) ?? label)
            var items = components.queryItems ?? []
            items.append(URLQueryItem(name: "issuer", value: issuer))
            components.queryItems = items
        } else {
            let label = accountName
            components.percentEncodedPath = "/" + (label.addingPercentEncoding(withAllowedCharacters: Self.pathAllowed) ?? label)
        }

        guard let url = components.url else {
            throw GoogleAuthInfoError.badURIFormat(components.string ?? "")
        }
        return url
    }

    private static let pathAllowed: CharacterSet = {
        var set = CharacterSet.urlPathAllowed
        set.remove(charactersIn: ":/?#[]@!$&'()*+,;=")
        return set
    }()

    /// Parses an `otpauth-migration://offline?data=...` export URI prototype.
    public static func parseExportUri(_ string: String) throws -> Export {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed) else {
            throw GoogleAuthInfoError.badURIFormat(trimmed)
        }
        return try parseExportUri(components)
    }

    public static func parseExportUri(_ components: URLComponents) throws -> Export {
        guard let scheme = components.scheme?.lowercased(), scheme == schemeExport else {
            throw GoogleAuthInfoError.unsupportedProtocol(components.scheme)
        }
        guard let host = components.host?.lowercased(), host == "offline" else {
            throw GoogleAuthInfoError.badURIFormat("Unsupported host")
        }
        let items = components.queryItems ?? []
        guard let dataStr = items.first(where: { $0.name == "data" })?.value else {
            throw GoogleAuthInfoError.missingParameter("data")
        }

        // Query values in URLs may decode '+' as space; restore standard base64 '+' if needed.
        let restored = dataStr.replacingOccurrences(of: " ", with: "+")
        let bytes: Data
        do {
            bytes = try Base64Codec.decode(restored)
        } catch {
            throw GoogleAuthInfoError.encoding("\(error)")
        }

        let payload = try GoogleAuthProtos.MigrationPayload.parse(from: bytes)
        var infos: [GoogleAuthInfo] = []

        for params in payload.otpParameters {
            let digits: Int
            switch params.digits {
            case 0, 1: digits = OtpInfo.defaultDigits
            case 2: digits = 8
            default: throw GoogleAuthInfoError.unsupportedDigits(Int(params.digits))
            }

            let algo: String
            switch params.algorithm {
            case 0, 1: algo = "SHA1"
            case 2: algo = "SHA256"
            case 3: algo = "SHA512"
            default: throw GoogleAuthInfoError.unsupportedAlgorithm(Int(params.algorithm))
            }

            guard !params.secret.isEmpty else {
                throw GoogleAuthInfoError.emptySecret
            }

            let otp: OtpInfo
            switch params.type {
            case 0, 2:
                otp = try TotpInfo(secret: params.secret, algorithm: algo, digits: digits, period: TotpInfo.defaultPeriod)
            case 1:
                otp = try HotpInfo(secret: params.secret, algorithm: algo, digits: digits, counter: params.counter)
            default:
                throw GoogleAuthInfoError.unsupportedType("type \(params.type)")
            }

            var name = params.name
            var issuer = params.issuer
            if issuer.isEmpty, let colonIdx = name.firstIndex(of: ":") {
                issuer = String(name[..<colonIdx])
                name = String(name[name.index(after: colonIdx)...])
            }
            infos.append(GoogleAuthInfo(info: otp, accountName: name, issuer: issuer))
        }

        return Export(
            entries: infos,
            batchId: payload.batchId,
            batchIndex: payload.batchIndex ?? 0,
            batchSize: payload.batchSize
        )
    }

    /// Google Authenticator multi-entry migration payload wrapper (`GoogleAuthInfo.Export`).
    public struct Export: Transferable, Equatable {
        public let entries: [GoogleAuthInfo]
        public let batchId: Int32
        public let batchIndex: Int32
        public let batchSize: Int32

        public init(entries: [GoogleAuthInfo], batchId: Int32 = 0, batchIndex: Int32 = 0, batchSize: Int32 = 1) {
            self.entries = entries
            self.batchId = batchId
            self.batchIndex = batchIndex
            self.batchSize = batchSize
        }

        public static func isSingleBatch(_ exports: [Export]) -> Bool {
            guard let first = exports.first else { return true }
            return exports.allSatisfy { $0.batchId == first.batchId }
        }

        public static func getMissingIndices(_ exports: [Export]) throws -> [Int] {
            guard isSingleBatch(exports) else {
                throw GoogleAuthInfoError.unsupportedBatch
            }
            guard let first = exports.first else { return [] }
            let present = Set(exports.map { Int($0.batchIndex) })
            var missing: [Int] = []
            if first.batchSize > 0 {
                for idx in 0..<Int(first.batchSize) where !present.contains(idx) {
                    missing.append(idx)
                }
            }
            return missing
        }

        public func getUri() throws -> URL {
            var payload = GoogleAuthProtos.MigrationPayload()
            payload.batchId = batchId
            payload.batchIndex = batchIndex
            payload.batchSize = batchSize
            payload.version = 1

            for info in entries {
                var params = GoogleAuthProtos.MigrationPayload.OtpParameters()
                params.secret = info.info.secret
                params.name = info.accountName
                params.issuer = info.issuer

                switch info.info.algorithm {
                case "SHA1": params.algorithm = 1
                case "SHA256": params.algorithm = 2
                case "SHA512": params.algorithm = 3
                case "MD5": params.algorithm = 4
                default:
                    throw GoogleAuthInfoError.unsupportedAlgorithm(0)
                }

                switch info.info.digits {
                case 6: params.digits = 1
                case 8: params.digits = 2
                default:
                    throw GoogleAuthInfoError.unsupportedDigits(info.info.digits)
                }

                switch info.info.typeId.lowercased() {
                case HotpInfo.id:
                    params.type = 1
                    params.counter = (info.info as? HotpInfo)?.counter ?? 0
                case TotpInfo.id, SteamInfo.steamId:
                    params.type = 2
                default:
                    throw GoogleAuthInfoError.unsupportedType(info.info.displayType)
                }

                payload.otpParameters.append(params)
            }

            let encodedBytes = payload.serializedData()
            let dataStr = Base64Codec.encode(encodedBytes)
            var components = URLComponents()
            components.scheme = GoogleAuthInfo.schemeExport
            components.host = "offline"
            components.queryItems = [URLQueryItem(name: "data", value: dataStr)]
            guard let url = components.url else {
                throw GoogleAuthInfoError.badURIFormat("Could not build migration URI")
            }
            return url
        }
    }
}

/// Hand-coded proto3 wire-format encoder/decoder matching `proto/google_auth.proto`.
/// Zero external dependencies; 100% compatible with Google Authenticator MigrationPayload.
public enum GoogleAuthProtos {
    public struct MigrationPayload: Equatable {
        public struct OtpParameters: Equatable {
            public var secret: Data = Data()
            public var name: String = ""
            public var issuer: String = ""
            /// 0=UNSPECIFIED, 1=SHA1, 2=SHA256, 3=SHA512, 4=MD5
            public var algorithm: Int32 = 0
            /// 0=UNSPECIFIED, 1=SIX, 2=EIGHT
            public var digits: Int32 = 0
            /// 0=UNSPECIFIED, 1=HOTP, 2=TOTP
            public var type: Int32 = 0
            public var counter: Int64 = 0

            public init() {}

            public func serializedData() -> Data {
                var out = Data()
                if !secret.isEmpty {
                    out.appendKey(fieldNumber: 1, wireType: 2)
                    out.appendVarint(UInt64(secret.count))
                    out.append(secret)
                }
                if !name.isEmpty {
                    out.appendString(fieldNumber: 2, value: name)
                }
                if !issuer.isEmpty {
                    out.appendString(fieldNumber: 3, value: issuer)
                }
                if algorithm != 0 {
                    out.appendKey(fieldNumber: 4, wireType: 0)
                    out.appendVarint(UInt64(bitPattern: Int64(algorithm)))
                }
                if digits != 0 {
                    out.appendKey(fieldNumber: 5, wireType: 0)
                    out.appendVarint(UInt64(bitPattern: Int64(digits)))
                }
                if type != 0 {
                    out.appendKey(fieldNumber: 6, wireType: 0)
                    out.appendVarint(UInt64(bitPattern: Int64(type)))
                }
                if counter != 0 {
                    out.appendKey(fieldNumber: 7, wireType: 0)
                    out.appendVarint(UInt64(bitPattern: counter))
                }
                return out
            }

            public static func parse(from data: Data) throws -> OtpParameters {
                var params = OtpParameters()
                var reader = ProtoReader(data: data)
                while !reader.isAtEnd {
                    let (field, wire) = try reader.readTag()
                    if field == 0 { break }
                    switch (field, wire) {
                    case (1, 2):
                        params.secret = try reader.readBytes()
                    case (2, 2):
                        params.name = try reader.readString()
                    case (3, 2):
                        params.issuer = try reader.readString()
                    case (4, 0):
                        params.algorithm = Int32(truncatingIfNeeded: try reader.readVarint())
                    case (5, 0):
                        params.digits = Int32(truncatingIfNeeded: try reader.readVarint())
                    case (6, 0):
                        params.type = Int32(truncatingIfNeeded: try reader.readVarint())
                    case (7, 0):
                        params.counter = Int64(bitPattern: try reader.readVarint())
                    default:
                        try reader.skipField(wireType: wire)
                    }
                }
                return params
            }
        }

        public var otpParameters: [OtpParameters] = []
        public var version: Int32 = 0
        public var batchSize: Int32 = 0
        public var batchIndex: Int32? = nil
        public var batchId: Int32 = 0

        public init() {}

        public func serializedData() -> Data {
            var out = Data()
            for param in otpParameters {
                let sub = param.serializedData()
                out.appendKey(fieldNumber: 1, wireType: 2)
                out.appendVarint(UInt64(sub.count))
                out.append(sub)
            }
            if version != 0 {
                out.appendKey(fieldNumber: 2, wireType: 0)
                out.appendVarint(UInt64(bitPattern: Int64(version)))
            }
            if batchSize != 0 {
                out.appendKey(fieldNumber: 3, wireType: 0)
                out.appendVarint(UInt64(bitPattern: Int64(batchSize)))
            }
            if let batchIndex = batchIndex {
                out.appendKey(fieldNumber: 4, wireType: 0)
                out.appendVarint(UInt64(bitPattern: Int64(batchIndex)))
            }
            if batchId != 0 {
                out.appendKey(fieldNumber: 5, wireType: 0)
                out.appendVarint(UInt64(bitPattern: Int64(batchId)))
            }
            return out
        }

        public static func parse(from data: Data) throws -> MigrationPayload {
            var payload = MigrationPayload()
            var reader = ProtoReader(data: data)
            while !reader.isAtEnd {
                let (field, wire) = try reader.readTag()
                if field == 0 { break }
                switch (field, wire) {
                case (1, 2):
                    let sub = try reader.readBytes()
                    payload.otpParameters.append(try OtpParameters.parse(from: sub))
                case (2, 0):
                    payload.version = Int32(truncatingIfNeeded: try reader.readVarint())
                case (3, 0):
                    payload.batchSize = Int32(truncatingIfNeeded: try reader.readVarint())
                case (4, 0):
                    payload.batchIndex = Int32(truncatingIfNeeded: try reader.readVarint())
                case (5, 0):
                    payload.batchId = Int32(truncatingIfNeeded: try reader.readVarint())
                default:
                    try reader.skipField(wireType: wire)
                }
            }
            return payload
        }
    }
}

private enum ProtoError: Error {
    case truncated
    case invalidWireType(Int)
}

private struct ProtoReader {
    let data: Data
    var index: Int = 0

    init(data: Data) {
        self.data = data
    }

    var isAtEnd: Bool {
        index >= data.count
    }

    mutating func readVarint() throws -> UInt64 {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while index < data.count {
            let byte = data[index]
            index += 1
            result |= UInt64(byte & 0x7F) << shift
            if (byte & 0x80) == 0 {
                return result
            }
            shift += 7
            if shift >= 64 {
                throw ProtoError.invalidWireType(0)
            }
        }
        throw ProtoError.truncated
    }

    mutating func readTag() throws -> (Int, Int) {
        let tag = try readVarint()
        let field = Int(tag >> 3)
        let wire = Int(tag & 0x07)
        return (field, wire)
    }

    mutating func readBytes() throws -> Data {
        let len = Int(try readVarint())
        guard len >= 0, index + len <= data.count else {
            throw ProtoError.truncated
        }
        let slice = data.subdata(in: index..<(index + len))
        index += len
        return slice
    }

    mutating func readString() throws -> String {
        let bytes = try readBytes()
        return String(data: bytes, encoding: .utf8) ?? ""
    }

    mutating func skipField(wireType: Int) throws {
        switch wireType {
        case 0:
            _ = try readVarint()
        case 1:
            guard index + 8 <= data.count else { throw ProtoError.truncated }
            index += 8
        case 2:
            let len = Int(try readVarint())
            guard index + len <= data.count else { throw ProtoError.truncated }
            index += len
        case 5:
            guard index + 4 <= data.count else { throw ProtoError.truncated }
            index += 4
        default:
            throw ProtoError.invalidWireType(wireType)
        }
    }
}

private extension Data {
    mutating func appendVarint(_ value: UInt64) {
        var v = value
        while v >= 0x80 {
            append(UInt8((v & 0x7F) | 0x80))
            v >>= 7
        }
        append(UInt8(v))
    }

    mutating func appendKey(fieldNumber: Int, wireType: Int) {
        appendVarint(UInt64((fieldNumber << 3) | wireType))
    }

    mutating func appendString(fieldNumber: Int, value: String) {
        let bytes = Data(value.utf8)
        appendKey(fieldNumber: fieldNumber, wireType: 2)
        appendVarint(UInt64(bytes.count))
        append(bytes)
    }
}
