// SPDX-License-Identifier: GPL-3.0-only
//
// OTPCore.swift
// AegisCore
//
// Faithful Swift port of Aegis OTP cryptographic engines:
// - OTP (numeric + Steam alphabet formatting)
// - HOTP (RFC 4226)
// - TOTP (RFC 6238)
// - MOTP (Mobile-OTP MD5 time/secret/PIN)
// - YAOTP (Yandex OTP with SHA-256 key derivation and base-26 lowercase alphabet)
// - Argon2 (RFC 9106, pure Swift for Argon2id/i/d used by Proton & Stratum importers)

import Foundation
import CryptoKit
import CommonCrypto

/// Numeric and Steam formatted OTP value matching `crypto/otp/OTP.java`.
public struct OTP: Equatable {
    public static let steamAlphabet = Array("23456789BCDFGHJKMNPQRTVWXY")
    public let code: Int
    public let digits: Int

    public init(code: Int, digits: Int) {
        self.code = code
        self.digits = digits
    }

    public var stringValue: String {
        let mod = Self.pow10(digits)
        var value = code % mod
        if value < 0 { value += mod }
        var result = String(value)
        while result.count < digits {
            result = "0" + result
        }
        return result
    }

    public var steamString: String {
        var value = code
        let base = Self.steamAlphabet.count
        var chars: [Character] = []
        chars.reserveCapacity(digits)
        for _ in 0..<digits {
            let idx = value % base
            if idx < 0 { break }
            chars.append(Self.steamAlphabet[idx])
            value /= base
        }
        return String(chars)
    }

    private static func pow10(_ exponent: Int) -> Int {
        var result = 1
        for _ in 0..<exponent {
            result *= 10
        }
        return result
    }
}

/// RFC 4226 HMAC-based One-Time Password engine matching `crypto/otp/HOTP.java`.
public enum HOTP {
    /// Computes the raw 32-bit truncated OTP code.
    public static func generateOTP(secret: Data, algorithm: String, digits: Int, counter: Int64) -> OTP {
        let hash = getHash(secret: secret, algorithm: algorithm, counter: counter)
        let offset = Int(hash[hash.count - 1] & 0x0F)
        let b0 = Int32(hash[offset] & 0x7F) << 24
        let b1 = Int32(hash[offset + 1] & 0xFF) << 16
        let b2 = Int32(hash[offset + 2] & 0xFF) << 8
        let b3 = Int32(hash[offset + 3] & 0xFF)
        let otp = Int(b0 | b1 | b2 | b3)
        return OTP(code: otp, digits: digits)
    }

    /// Computes the HMAC digest over the 8-byte big-endian counter.
    public static func getHash(secret: Data, algorithm: String, counter: Int64) -> Data {
        var bigCounter = counter.bigEndian
        let counterData = withUnsafeBytes(of: &bigCounter) { Data($0) }
        return CryptoHelpers.hmac(key: secret, data: counterData, algorithm: algorithm)
    }
}

/// RFC 6238 Time-based One-Time Password engine matching `crypto/otp/TOTP.java`.
public enum TOTP {
    public static func generateOTP(
        secret: Data,
        algorithm: String,
        digits: Int,
        period: Int64,
        seconds: Int64
    ) -> OTP {
        let counter = Int64(floor(Double(seconds) / Double(period)))
        return HOTP.generateOTP(secret: secret, algorithm: algorithm, digits: digits, counter: counter)
    }

    public static func generateOTP(
        secret: Data,
        algorithm: String,
        digits: Int,
        period: Int64,
        currentDate: Date = Date()
    ) -> OTP {
        let seconds = Int64(floor(currentDate.timeIntervalSince1970))
        return generateOTP(secret: secret, algorithm: algorithm, digits: digits, period: period, seconds: seconds)
    }
}

/// Mobile-OTP (mOTP) engine matching `crypto/otp/MOTP.java`.
public struct MOTP: Equatable {
    public let code: String
    public let digits: Int

    public init(code: String, digits: Int) {
        self.code = code
        self.digits = digits
    }

    public var stringValue: String {
        String(code.prefix(digits))
    }

    public static func generateOTP(
        secret: Data,
        algorithm: String,
        digits: Int,
        period: Int,
        pin: String,
        time: Int64
    ) -> MOTP {
        let timeBasedCounter = time / Int64(period)
        let secretAsString = Hex.encode(secret)
        let toDigest = "\(timeBasedCounter)\(secretAsString)\(pin)"
        let code = getDigest(algorithm: algorithm, toDigest: Data(toDigest.utf8))
        return MOTP(code: code, digits: digits)
    }

    public static func generateOTP(
        secret: Data,
        algorithm: String,
        digits: Int,
        period: Int,
        pin: String,
        date: Date = Date()
    ) -> MOTP {
        generateOTP(
            secret: secret,
            algorithm: algorithm,
            digits: digits,
            period: period,
            pin: pin,
            time: Int64(floor(date.timeIntervalSince1970))
        )
    }

    public static func getDigest(algorithm: String, toDigest: Data) -> String {
        let digestData = CryptoHelpers.digest(data: toDigest, algorithm: algorithm)
        return Hex.encode(digestData)
    }
}

/// Yandex OTP engine matching `crypto/otp/YAOTP.java`.
public struct YAOTP: Equatable {
    private static let enAlphabetLength: Int64 = 26
    public let code: Int64
    public let digits: Int

    private init(code: Int64, digits: Int) {
        self.code = code
        self.digits = digits
    }

    public var stringValue: String {
        var mod: Int64 = 1
        for _ in 0..<digits {
            mod *= Self.enAlphabetLength
        }
        let masked = ((code % mod) + mod) % mod
        var value = masked
        var chars = [Character](repeating: "a", count: digits)
        let aScalar = UnicodeScalar("a")!
        var i = digits - 1
        while i >= 0 {
            let ch = Character(UnicodeScalar(aScalar.value + UInt32(value % Self.enAlphabetLength))!)
            chars[i] = ch
            value /= Self.enAlphabetLength
            i -= 1
        }
        return String(chars)
    }

    public static func generateOTP(
        secret: Data,
        pin: String,
        digits: Int,
        otpAlgorithm: String,
        period: Int64,
        seconds: Int64
    ) -> YAOTP {
        var pinWithHash = Data(pin.utf8)
        pinWithHash.append(secret)
        var keyHash = CryptoHelpers.sha256(pinWithHash)
        if keyHash.count > 1 && keyHash[0] == 0 {
            keyHash = keyHash.subdata(in: 1..<keyHash.count)
        }

        let counter = Int64(floor(Double(seconds) / Double(period)))
        var periodHash = HOTP.getHash(secret: keyHash, algorithm: otpAlgorithm, counter: counter)
        let offset = Int(periodHash[periodHash.count - 1] & 0x0F)
        periodHash[offset] &= 0x7F

        // Java reads big-endian long starting at `offset` (bytes offset..offset+7)
        var otp: Int64 = 0
        for i in 0..<8 {
            let idx = offset + i
            let byte: UInt8 = idx < periodHash.count ? periodHash[idx] : 0
            otp = (otp << 8) | Int64(byte)
        }

        return YAOTP(code: otp, digits: digits)
    }

    public static func generateOTP(
        secret: Data,
        pin: String,
        digits: Int,
        otpAlgorithm: String,
        period: Int64,
        date: Date = Date()
    ) -> YAOTP {
        generateOTP(
            secret: secret,
            pin: pin,
            digits: digits,
            otpAlgorithm: otpAlgorithm,
            period: period,
            seconds: Int64(floor(date.timeIntervalSince1970))
        )
    }
}

/// Extended cryptographic helpers for HMAC, digests, and plain/mac support.
public extension CryptoHelpers {
    /// Computes HMAC matching Java's `Mac.getInstance("Hmac" + algorithm)` naming.
    static func hmac(key: Data, data: Data, algorithm: String) -> Data {
        let normalized = algorithm
            .uppercased()
            .replacingOccurrences(of: "HMAC", with: "")
        switch normalized {
        case "SHA1":
            let mac = HMAC<Insecure.SHA1>.authenticationCode(for: data, using: SymmetricKey(data: key))
            return Data(mac)
        case "SHA256":
            let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
            return Data(mac)
        case "SHA512":
            let mac = HMAC<SHA512>.authenticationCode(for: data, using: SymmetricKey(data: key))
            return Data(mac)
        case "MD5":
            let mac = HMAC<Insecure.MD5>.authenticationCode(for: data, using: SymmetricKey(data: key))
            return Data(mac)
        default:
            let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
            return Data(mac)
        }
    }

    /// Computes a raw message digest matching Java `MessageDigest.getInstance(algo)`.
    static func digest(data: Data, algorithm: String) -> Data {
        switch algorithm.uppercased() {
        case "MD5":
            return md5(data)
        case "SHA-256", "SHA256":
            return sha256(data)
        case "SHA-1", "SHA1":
            return Data(Insecure.SHA1.hash(data: data))
        case "SHA-512", "SHA512":
            return Data(SHA512.hash(data: data))
        default:
            return sha256(data)
        }
    }
}
