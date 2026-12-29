// SPDX-License-Identifier: GPL-3.0-only
//
// OtpInfo.swift
// AegisCore
//
// Faithful Swift port of Aegis `otp/` hierarchy:
// - OtpInfo, TotpInfo, HotpInfo, SteamInfo, MotpInfo, YandexInfo
// - Exception types: OtpInfoError, GoogleAuthInfoError

import Foundation

public enum OtpInfoError: Error, Equatable, LocalizedError {
    case emptySecret
    case invalidAlgorithm(String)
    case invalidDigits(Int)
    case invalidPeriod(Int)
    case invalidCounter(Int64)
    case pinNotSet
    case unsupportedType(String)
    case yandexInvalidSecretLength(Int)
    case yandexInvalidChecksum
    case invalidJSON(String)

    public var errorDescription: String? {
        switch self {
        case .emptySecret: return "Secret is empty"
        case .invalidAlgorithm(let algo): return "Unsupported algorithm: \(algo)"
        case .invalidDigits(let digits): return "Unsupported amount of digits: \(digits)"
        case .invalidPeriod(let period): return "Bad period: \(period)"
        case .invalidCounter(let counter): return "Bad counter: \(counter)"
        case .pinNotSet: return "PIN must be set before generating an OTP"
        case .unsupportedType(let type): return "Unsupported OTP type: \(type)"
        case .yandexInvalidSecretLength(let len): return "Invalid Yandex secret length: \(len) bytes"
        case .yandexInvalidChecksum: return "Yandex secret checksum invalid"
        case .invalidJSON(let msg): return "Invalid OTP JSON: \(msg)"
        }
    }
}

/// Base OTP configuration model matching `otp/OtpInfo.java`.
public class OtpInfo: Equatable {
    public static let defaultDigits = 6
    public static let defaultAlgorithm = "SHA1"

    public var secret: Data
    public var algorithm: String
    public var digits: Int

    public convenience init(secret: Data) throws {
        try self.init(secret: secret, algorithm: Self.defaultAlgorithm, digits: Self.defaultDigits)
    }

    public init(secret: Data, algorithm: String, digits: Int) throws {
        self.secret = secret
        self.algorithm = Self.defaultAlgorithm
        self.digits = Self.defaultDigits
        try setAlgorithm(algorithm)
        try setDigits(digits)
    }

    /// Computes the current OTP code for this configuration.
    public func getOtp() throws -> String {
        fatalError("Subclasses must override getOtp()")
    }

    /// Computes the OTP code for a given timestamp (seconds since epoch).
    public func getOtp(time: Int64) throws -> String {
        try getOtp()
    }

    /// Computes the OTP code for a given Date.
    public func getOtp(date: Date) throws -> String {
        try getOtp(time: Int64(floor(date.timeIntervalSince1970)))
    }

    /// Whether this OTP type changes automatically over time (TOTP-like).
    public var isTimeBased: Bool {
        false
    }

    /// Period in seconds for time-based OTPs, or 30 by default.
    public var periodSeconds: Int {
        30
    }

    /// Type identifier matching Aegis JSON schema (`totp`, `hotp`, `steam`, `motp`, `yandex`).
    public var typeId: String {
        "totp"
    }

    /// Display type name matching `getType()` in Aegis Java.
    public var displayType: String {
        typeId.uppercased()
    }

    public func checkSecret() throws {
        if secret.isEmpty {
            throw OtpInfoError.emptySecret
        }
    }

    public static func isAlgorithmValid(_ algorithm: String) -> Bool {
        let upper = algorithm.uppercased()
        return upper == "SHA1" || upper == "SHA256" || upper == "SHA512" || upper == "MD5"
    }

    public func setAlgorithm(_ algorithm: String) throws {
        var normalized = algorithm
        if normalized.hasPrefix("Hmac") || normalized.hasPrefix("HMAC") || normalized.hasPrefix("hmac") {
            normalized = String(normalized.dropFirst(4))
        }
        normalized = normalized.uppercased()
        guard Self.isAlgorithmValid(normalized) else {
            throw OtpInfoError.invalidAlgorithm(normalized)
        }
        self.algorithm = normalized
    }

    public static func isDigitsValid(_ digits: Int) -> Bool {
        digits > 0 && digits <= 10
    }

    public func setDigits(_ digits: Int) throws {
        guard Self.isDigitsValid(digits) else {
            throw OtpInfoError.invalidDigits(digits)
        }
        self.digits = digits
    }

    public func toJson() -> [String: Any] {
        [
            "secret": Base32.encode(secret),
            "algo": algorithm,
            "digits": digits
        ]
    }

    public static func fromJson(type: String, obj: [String: Any]) throws -> OtpInfo {
        guard let secretStr = obj["secret"] as? String,
              let algoStr = obj["algo"] as? String,
              let digitsNum = obj["digits"] as? Int else {
            throw OtpInfoError.invalidJSON("Missing required secret/algo/digits fields")
        }

        let secret: Data
        do {
            secret = try Base32.decode(secretStr)
        } catch {
            throw OtpInfoError.invalidJSON("Invalid Base32 secret")
        }

        var algo = algoStr
        if type != MotpInfo.id && algo == "MD5" {
            algo = defaultAlgorithm
        }

        switch type {
        case TotpInfo.id:
            guard let period = obj["period"] as? Int else {
                throw OtpInfoError.invalidJSON("Missing period")
            }
            return try TotpInfo(secret: secret, algorithm: algo, digits: digitsNum, period: period)
        case SteamInfo.id:
            guard let period = obj["period"] as? Int else {
                throw OtpInfoError.invalidJSON("Missing period")
            }
            return try SteamInfo(secret: secret, algorithm: algo, digits: digitsNum, period: period)
        case HotpInfo.id:
            guard let counter = obj["counter"] as? Int64 ?? (obj["counter"] as? Int).map(Int64.init) else {
                throw OtpInfoError.invalidJSON("Missing counter")
            }
            return try HotpInfo(secret: secret, algorithm: algo, digits: digitsNum, counter: counter)
        case YandexInfo.id:
            let pin = obj["pin"] as? String
            return try YandexInfo(secret: secret, pin: pin)
        case MotpInfo.id:
            let pin = obj["pin"] as? String
            return try MotpInfo(secret: secret, pin: pin)
        default:
            throw OtpInfoError.unsupportedType(type)
        }
    }

    public func equals(_ other: OtpInfo) -> Bool {
        typeId == other.typeId
            && secret == other.secret
            && algorithm == other.algorithm
            && digits == other.digits
    }

    public static func == (lhs: OtpInfo, rhs: OtpInfo) -> Bool {
        lhs.equals(rhs)
    }
}

/// TOTP model matching `otp/TotpInfo.java`.
public class TotpInfo: OtpInfo {
    public static let id = "totp"
    public static let defaultPeriod = 30

    public private(set) var period: Int = TotpInfo.defaultPeriod

    public override var isTimeBased: Bool { true }
    public override var periodSeconds: Int { period }
    public override var typeId: String { Self.id }

    public override init(secret: Data) throws {
        try super.init(secret: secret, algorithm: OtpInfo.defaultAlgorithm, digits: OtpInfo.defaultDigits)
        try setPeriod(Self.defaultPeriod)
    }

    public init(secret: Data, algorithm: String, digits: Int, period: Int) throws {
        try super.init(secret: secret, algorithm: algorithm, digits: digits)
        try setPeriod(period)
    }

    public override func getOtp() throws -> String {
        try getOtp(time: Int64(floor(Date().timeIntervalSince1970)))
    }

    public override func getOtp(time: Int64) throws -> String {
        try checkSecret()
        let otp = TOTP.generateOTP(
            secret: secret,
            algorithm: "Hmac" + algorithm,
            digits: digits,
            period: Int64(period),
            seconds: time
        )
        return otp.stringValue
    }

    public static func isPeriodValid(_ period: Int) -> Bool {
        period > 0 && period <= Int(Int32.max) / 1000
    }

    public func setPeriod(_ period: Int) throws {
        guard Self.isPeriodValid(period) else {
            throw OtpInfoError.invalidPeriod(period)
        }
        self.period = period
    }

    public var millisTillNextRotation: Int64 {
        Self.millisTillNextRotation(period: period)
    }

    public static func millisTillNextRotation(period: Int) -> Int64 {
        let p = Int64(period) * 1000
        let now = Int64(floor(Date().timeIntervalSince1970 * 1000))
        return p - (now % p)
    }

    public override func toJson() -> [String: Any] {
        var obj = super.toJson()
        obj["period"] = period
        return obj
    }

    public override func equals(_ other: OtpInfo) -> Bool {
        guard let totp = other as? TotpInfo else { return false }
        return super.equals(other) && period == totp.period
    }
}

/// HOTP model matching `otp/HotpInfo.java`.
public final class HotpInfo: OtpInfo {
    public static let id = "hotp"
    public static let defaultCounter: Int64 = 0

    public private(set) var counter: Int64 = 0

    public override var typeId: String { Self.id }
    public override var isTimeBased: Bool { false }

    public override init(secret: Data) throws {
        try super.init(secret: secret, algorithm: OtpInfo.defaultAlgorithm, digits: OtpInfo.defaultDigits)
        try setCounter(Self.defaultCounter)
    }

    public init(secret: Data, counter: Int64) throws {
        try super.init(secret: secret, algorithm: OtpInfo.defaultAlgorithm, digits: OtpInfo.defaultDigits)
        try setCounter(counter)
    }

    public init(secret: Data, algorithm: String, digits: Int, counter: Int64) throws {
        try super.init(secret: secret, algorithm: algorithm, digits: digits)
        try setCounter(counter)
    }

    public override func getOtp() throws -> String {
        try checkSecret()
        let otp = HOTP.generateOTP(
            secret: secret,
            algorithm: "Hmac" + algorithm,
            digits: digits,
            counter: counter
        )
        return otp.stringValue
    }

    public static func isCounterValid(_ counter: Int64) -> Bool {
        counter >= 0
    }

    public func setCounter(_ counter: Int64) throws {
        guard Self.isCounterValid(counter) else {
            throw OtpInfoError.invalidCounter(counter)
        }
        self.counter = counter
    }

    public func incrementCounter() throws {
        try setCounter(counter + 1)
    }

    public override func toJson() -> [String: Any] {
        var obj = super.toJson()
        obj["counter"] = counter
        return obj
    }

    public override func equals(_ other: OtpInfo) -> Bool {
        guard let hotp = other as? HotpInfo else { return false }
        return super.equals(other) && counter == hotp.counter
    }
}

/// Steam Guard 5-character OTP model matching `otp/SteamInfo.java`.
public final class SteamInfo: TotpInfo {
    public static let steamId = "steam"
    public static let steamDigits = 5

    public override init(secret: Data) throws {
        try super.init(secret: secret, algorithm: OtpInfo.defaultAlgorithm, digits: Self.steamDigits, period: TotpInfo.defaultPeriod)
    }

    public override init(secret: Data, algorithm: String, digits: Int, period: Int) throws {
        try super.init(secret: secret, algorithm: algorithm, digits: digits, period: period)
    }

    public override var typeId: String { Self.steamId }
    public override var displayType: String { "Steam" }

    public override func getOtp(time: Int64) throws -> String {
        try checkSecret()
        let otp = TOTP.generateOTP(
            secret: secret,
            algorithm: "Hmac" + algorithm,
            digits: digits,
            period: Int64(period),
            seconds: time
        )
        return otp.steamString
    }

    public override func equals(_ other: OtpInfo) -> Bool {
        guard other is SteamInfo else { return false }
        return super.equals(other)
    }
}

/// Mobile-OTP (mOTP) model matching `otp/MotpInfo.java`.
public final class MotpInfo: TotpInfo {
    public static let motpId = "motp"
    public static let scheme = "motp"
    public static let motpAlgorithm = "MD5"
    public static let motpPeriod = 10
    public static let motpDigits = 6

    public private(set) var pin: String?

    public override var typeId: String { Self.motpId }

    public override init(secret: Data) throws {
        try super.init(secret: secret, algorithm: Self.motpAlgorithm, digits: Self.motpDigits, period: Self.motpPeriod)
    }

    public init(secret: Data, pin: String?) throws {
        try super.init(secret: secret, algorithm: Self.motpAlgorithm, digits: Self.motpDigits, period: Self.motpPeriod)
        self.pin = pin
    }

    public override func getOtp(time: Int64) throws -> String {
        guard let pin = pin else {
            throw OtpInfoError.pinNotSet
        }
        let otp = MOTP.generateOTP(
            secret: secret,
            algorithm: algorithm,
            digits: digits,
            period: period,
            pin: pin,
            time: time
        )
        return otp.stringValue
    }

    public func setPin(_ pin: String?) {
        self.pin = pin
    }

    public override func toJson() -> [String: Any] {
        var obj = super.toJson()
        obj["pin"] = pin ?? NSNull()
        return obj
    }

    public override func equals(_ other: OtpInfo) -> Bool {
        guard let motp = other as? MotpInfo else { return false }
        return super.equals(other) && pin == motp.pin
    }
}

/// Yandex OTP model matching `otp/YandexInfo.java`.
public final class YandexInfo: TotpInfo {
    public static let yandexDefaultAlgorithm = "SHA256"
    public static let yandexDigits = 8
    public static let secretLength = 16
    public static let secretFullLength = 26
    public static let yandexId = "yandex"
    public static let hostId = "yaotp"

    public private(set) var pin: String?

    public override var typeId: String { Self.yandexId }
    public override var displayType: String { "Yandex" }

    public override init(secret: Data) throws {
        try super.init(secret: secret, algorithm: Self.yandexDefaultAlgorithm, digits: Self.yandexDigits, period: TotpInfo.defaultPeriod)
        self.secret = try Self.parseSecret(secret)
    }

    public init(secret: Data, pin: String?) throws {
        try super.init(secret: secret, algorithm: Self.yandexDefaultAlgorithm, digits: Self.yandexDigits, period: TotpInfo.defaultPeriod)
        self.secret = try Self.parseSecret(secret)
        self.pin = pin
    }

    public override func getOtp(time: Int64) throws -> String {
        guard let pin = pin else {
            throw OtpInfoError.pinNotSet
        }
        let otp = YAOTP.generateOTP(
            secret: secret,
            pin: pin,
            digits: digits,
            otpAlgorithm: "Hmac" + algorithm,
            period: Int64(period),
            seconds: time
        )
        return otp.stringValue
    }

    public func setPin(_ pin: String?) {
        self.pin = pin
    }

    public override func toJson() -> [String: Any] {
        var obj = super.toJson()
        obj["pin"] = pin ?? NSNull()
        return obj
    }

    public static func parseSecret(_ secret: Data) throws -> Data {
        try validateSecret(secret)
        if secret.count != secretLength {
            return secret.subdata(in: 0..<secretLength)
        }
        return secret
    }

    /// Faithful port of `YandexInfo.validateSecret(byte[])` (13-bit BCH checksum from KeeYaOtp).
    public static func validateSecret(_ secret: Data) throws {
        guard secret.count == secretLength || secret.count == secretFullLength else {
            throw OtpInfoError.yandexInvalidSecretLength(secret.count)
        }
        if secret.count == secretLength {
            return
        }

        let b = [UInt8](secret)
        let originalChecksum = UInt16((UInt16(b[b.count - 2] & 0x0F) << 8) | UInt16(b[b.count - 1]))

        var accum: UInt16 = 0
        var accumBits = 0
        var inputTotalBitsAvailable = b.count * 8 - 12
        var inputIndex = 0
        var inputBitsAvailable = 8

        while inputTotalBitsAvailable > 0 {
            var requiredBits = 13 - accumBits
            if inputTotalBitsAvailable < requiredBits {
                requiredBits = inputTotalBitsAvailable
            }

            while requiredBits > 0 {
                let mask = (1 << inputBitsAvailable) - 1
                var curInput = Int(b[inputIndex] & UInt8(mask & 0xFF)) & 0xFF
                let bitsToRead = min(requiredBits, inputBitsAvailable)

                curInput >>= (inputBitsAvailable - bitsToRead)
                accum = UInt16((Int(accum) << bitsToRead) | curInput)

                inputTotalBitsAvailable -= bitsToRead
                requiredBits -= bitsToRead
                inputBitsAvailable -= bitsToRead
                accumBits += bitsToRead

                if inputBitsAvailable == 0 {
                    inputIndex += 1
                    inputBitsAvailable = 8
                }
            }

            if accumBits == 13 {
                accum ^= 0b1_1000_1111_0011
            }
            accumBits = 16 - leadingZeros(accum)
        }

        if accum != originalChecksum {
            throw OtpInfoError.yandexInvalidChecksum
        }
    }

    private static func leadingZeros(_ value: UInt16) -> Int {
        if value == 0 { return 16 }
        var v = value
        var n = 0
        if (v & 0xFF00) == 0 { n += 8; v <<= 8 }
        if (v & 0xF000) == 0 { n += 4; v <<= 4 }
        if (v & 0xC000) == 0 { n += 2; v <<= 2 }
        if (v & 0x8000) == 0 { n += 1 }
        return n
    }

    public override func equals(_ other: OtpInfo) -> Bool {
        guard let yandex = other as? YandexInfo else { return false }
        return super.equals(other) && pin == yandex.pin
    }
}
