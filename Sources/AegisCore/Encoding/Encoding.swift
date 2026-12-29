// SPDX-License-Identifier: GPL-3.0-only
//
// Encoding.swift
// AegisCore
//
// Faithful Swift port of Aegis encoding utilities:
// - Base32 (RFC 4648, case-insensitive decode, unpadded encode)
// - Hex (RFC 4648 base16, case-insensitive decode, lowercase encode)
// - Base64 (standard RFC 4648 wrapper with error handling)

import Foundation

/// Errors thrown during binary encoding or decoding operations.
public enum EncodingError: Error, Equatable, LocalizedError {
    case invalidBase32(String)
    case invalidHex(String)
    case invalidBase64(String)
    case invalidUTF8

    public var errorDescription: String? {
        switch self {
        case .invalidBase32(let detail): return "Invalid Base32 input: \(detail)"
        case .invalidHex(let detail): return "Invalid Hex input: \(detail)"
        case .invalidBase64(let detail): return "Invalid Base64 input: \(detail)"
        case .invalidUTF8: return "Invalid UTF-8 byte sequence"
        }
    }
}

/// RFC 4648 Base32 encoder and decoder matching Aegis `encoding/Base32.java`.
public enum Base32 {
    private static let alphabet: [UInt8] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
    private static let decodeTable: [Int8] = {
        var table = [Int8](repeating: -1, count: 256)
        for (index, ch) in alphabet.enumerated() {
            table[Int(ch)] = Int8(index)
        }
        // Also accept lowercase ASCII letters per Aegis toUpperCase(Locale.ROOT)
        for i in 0..<26 {
            table[Int(("a" as Character).asciiValue!) + i] = Int8(i)
        }
        return table
    }()

    /// Decodes a Base32 string (case-insensitive, accepting optional `=` padding).
    public static func decode(_ input: String) throws -> Data {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return Data()
        }

        var out = Data()
        out.reserveCapacity((trimmed.utf8.count * 5) / 8)

        var buffer: UInt64 = 0
        var bitsLeft = 0
        var sawPadding = false

        for byte in trimmed.utf8 {
            if byte == UInt8(ascii: "=") {
                sawPadding = true
                continue
            }
            if sawPadding {
                throw EncodingError.invalidBase32("Unexpected character after padding")
            }
            let value = decodeTable[Int(byte)]
            if value < 0 {
                throw EncodingError.invalidBase32("Illegal character byte \(byte)")
            }
            buffer = (buffer << 5) | UInt64(UInt8(bitPattern: value))
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                let extracted = UInt8((buffer >> UInt64(bitsLeft)) & 0xFF)
                out.append(extracted)
            }
        }

        if bitsLeft > 0 {
            let mask = (1 << bitsLeft) - 1
            let remainder = Int(buffer) & mask
            if remainder != 0 {
                throw EncodingError.invalidBase32("Non-zero trailing bits")
            }
        }

        return out
    }

    /// Encodes bytes to unpadded uppercase RFC 4648 Base32 (matches Aegis `omitPadding()`).
    public static func encode(_ data: Data) -> String {
        if data.isEmpty {
            return ""
        }
        var result = ""
        result.reserveCapacity((data.count * 8 + 4) / 5)

        var buffer: UInt32 = 0
        var bitsLeft = 0

        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bitsLeft += 8
            while bitsLeft >= 5 {
                bitsLeft -= 5
                let index = Int((buffer >> UInt32(bitsLeft)) & 0x1F)
                result.append(Character(UnicodeScalar(alphabet[index])))
            }
        }

        if bitsLeft > 0 {
            let index = Int((buffer << UInt32(5 - bitsLeft)) & 0x1F)
            result.append(Character(UnicodeScalar(alphabet[index])))
        }

        return result
    }

    /// Convenience UTF-8 string Base32 encoder.
    public static func encode(_ string: String) -> String {
        encode(Data(string.utf8))
    }
}

/// RFC 4648 Base16 (Hex) encoder and decoder matching Aegis `encoding/Hex.java`.
public enum Hex {
    private static let lowercaseDigits: [UInt8] = Array("0123456789abcdef".utf8)

    public static func decode(_ input: String) throws -> Data {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let bytes = Array(trimmed.utf8)
        if bytes.count % 2 != 0 {
            throw EncodingError.invalidHex("Odd length hex string: \(bytes.count)")
        }
        var out = Data()
        out.reserveCapacity(bytes.count / 2)
        var i = 0
        while i < bytes.count {
            guard let hi = nibble(bytes[i]), let lo = nibble(bytes[i + 1]) else {
                throw EncodingError.invalidHex("Invalid hex character")
            }
            out.append((hi << 4) | lo)
            i += 2
        }
        return out
    }

    public static func encode(_ data: Data) -> String {
        var out = [UInt8]()
        out.reserveCapacity(data.count * 2)
        for b in data {
            out.append(lowercaseDigits[Int(b >> 4)])
            out.append(lowercaseDigits[Int(b & 0x0F)])
        }
        return String(bytes: out, encoding: .utf8) ?? ""
    }

    private static func nibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57: return byte - 48 // '0'...'9'
        case 65...70: return byte - 55 // 'A'...'F'
        case 97...102: return byte - 87 // 'a'...'f'
        default: return nil
        }
    }
}

/// Standard RFC 4648 Base64 wrapper matching Aegis `encoding/Base64.java`.
public enum Base64Codec {
    public static func decode(_ input: String) throws -> Data {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: trimmed) else {
            throw EncodingError.invalidBase64("Malformed Base64 payload")
        }
        return data
    }

    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
    }
}
