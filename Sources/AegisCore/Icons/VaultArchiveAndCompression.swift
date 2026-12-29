// SPDX-License-Identifier: GPL-3.0-only
//
// VaultArchiveAndCompression.swift
// AegisCore
//
// Archive creation & extraction helpers supporting Aegis ZIP icon pack packaging,
// Authenticator Plus / WinZip AES detection, and raw DEFLATE/inflate compression.

import Foundation
import zlib

/// Lightweight ZIP archive writer capable of creating uncompressed (stored) or raw-deflate archives,
/// used for generating icon packs and diagnostic bundles.
public enum ZipArchiveWriter {
    public struct Entry: Equatable {
        public let path: String
        public let data: Data
        public let compress: Bool

        public init(path: String, data: Data, compress: Bool = false) {
            self.path = path
            self.data = data
            self.compress = compress
        }
    }

    private static let crcTable: [UInt32] = {
        var table = [UInt32](repeating: 0, count: 256)
        for n in 0..<256 {
            var c = UInt32(n)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
            }
            table[n] = c
        }
        return table
    }()

    public static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            crc = (crc >> 8) ^ crcTable[Int((crc ^ UInt32(byte)) & 0xFF)]
        }
        return crc ^ 0xFFFF_FFFF
    }

    /// Compresses bytes with raw DEFLATE (RFC 1951) using zlib windowBits = -15.
    public static func deflateRaw(_ input: Data) -> Data? {
        guard !input.isEmpty else { return Data() }
        var stream = z_stream()
        let status = deflateInit2_(
            &stream,
            Z_DEFAULT_COMPRESSION,
            Z_DEFLATED,
            -15,
            8,
            Z_DEFAULT_STRATEGY,
            zlibVersion(),
            Int32(MemoryLayout<z_stream>.size)
        )
        guard status == Z_OK else { return nil }
        defer { deflateEnd(&stream) }

        var out = Data()
        let chunkSize = 16384
        var buffer = [UInt8](repeating: 0, count: chunkSize)

        let result: Int32 = input.withUnsafeBytes { inPtr in
            stream.next_in = UnsafeMutablePointer(mutating: inPtr.bindMemory(to: Bytef.self).baseAddress)
            stream.avail_in = uInt(input.count)
            var res: Int32 = Z_OK
            repeat {
                var producedLen = 0
                res = buffer.withUnsafeMutableBytes { outPtr in
                    stream.next_out = outPtr.bindMemory(to: Bytef.self).baseAddress
                    stream.avail_out = uInt(chunkSize)
                    let r = deflate(&stream, Z_FINISH)
                    producedLen = chunkSize - Int(stream.avail_out)
                    return r
                }
                if producedLen > 0 {
                    out.append(contentsOf: buffer[0..<producedLen])
                }
            } while res == Z_OK
            return res
        }
        guard result == Z_STREAM_END else { return nil }
        return out
    }

    /// Builds a standard ZIP archive from entries.
    public static func archive(entries: [Entry]) -> Data {
        var out = Data()
        var centralDirectory = Data()
        var records: [(pathBytes: Data, crc: UInt32, compSize: UInt32, origSize: UInt32, method: UInt16, localOffset: UInt32)] = []

        for entry in entries {
            let pathBytes = Data(entry.path.utf8)
            let crc = crc32(entry.data)
            let compressed: Data
            let method: UInt16
            if entry.compress, let deflated = deflateRaw(entry.data), deflated.count < entry.data.count {
                compressed = deflated
                method = 8
            } else {
                compressed = entry.data
                method = 0
            }

            let localOffset = UInt32(out.count)
            // Local file header signature 0x04034b50
            out.appendLE32(0x04034B50)
            out.appendLE16(20) // version needed
            out.appendLE16(0) // flags
            out.appendLE16(method)
            out.appendLE16(0) // mod time
            out.appendLE16(0) // mod date
            out.appendLE32(crc)
            out.appendLE32(UInt32(compressed.count))
            out.appendLE32(UInt32(entry.data.count))
            out.appendLE16(UInt16(pathBytes.count))
            out.appendLE16(0) // extra len
            out.append(pathBytes)
            out.append(compressed)

            records.append((pathBytes, crc, UInt32(compressed.count), UInt32(entry.data.count), method, localOffset))
        }

        let cdOffset = UInt32(out.count)
        for rec in records {
            centralDirectory.appendLE32(0x02014B50)
            centralDirectory.appendLE16(20)
            centralDirectory.appendLE16(20)
            centralDirectory.appendLE16(0)
            centralDirectory.appendLE16(rec.method)
            centralDirectory.appendLE16(0)
            centralDirectory.appendLE16(0)
            centralDirectory.appendLE32(rec.crc)
            centralDirectory.appendLE32(rec.compSize)
            centralDirectory.appendLE32(rec.origSize)
            centralDirectory.appendLE16(UInt16(rec.pathBytes.count))
            centralDirectory.appendLE16(0) // extra
            centralDirectory.appendLE16(0) // comment
            centralDirectory.appendLE16(0) // disk
            centralDirectory.appendLE16(0) // internal attr
            centralDirectory.appendLE32(0) // external attr
            centralDirectory.appendLE32(rec.localOffset)
            centralDirectory.append(rec.pathBytes)
        }
        let cdSize = UInt32(centralDirectory.count)
        out.append(centralDirectory)

        // End of Central Directory
        out.appendLE32(0x06054B50)
        out.appendLE16(0)
        out.appendLE16(0)
        out.appendLE16(UInt16(records.count))
        out.appendLE16(UInt16(records.count))
        out.appendLE32(cdSize)
        out.appendLE32(cdOffset)
        out.appendLE16(0)
        return out
    }
}

private extension Data {
    mutating func appendLE16(_ value: UInt16) {
        var le = value.littleEndian
        let bytes = Swift.withUnsafeBytes(of: &le) { Data($0) }
        append(bytes)
    }

    mutating func appendLE32(_ value: UInt32) {
        var le = value.littleEndian
        let bytes = Swift.withUnsafeBytes(of: &le) { Data($0) }
        append(bytes)
    }
}

/// Detects ZIP container properties including encrypted entry hints and pack.json presence.
public enum ZipContainerInspector {
    public struct Summary: Equatable {
        public let entryCount: Int
        public let hasPackJson: Bool
        public let hasAccountsTxt: Bool
        public let hasEncryptedFlags: Bool
        public let totalUncompressedBytes: Int
    }

    public static func inspect(_ zipData: Data) -> Summary? {
        let bytes = [UInt8](zipData)
        var p = 0
        var count = 0
        var hasPackJson = false
        var hasAccountsTxt = false
        var hasEncrypted = false
        var totalUncompressed = 0

        while p + 30 <= bytes.count && read32(bytes, p) == 0x04034B50 {
            let flags = read16(bytes, p + 6)
            let usize = Int(read32(bytes, p + 22))
            let nlen = Int(read16(bytes, p + 26))
            let elen = Int(read16(bytes, p + 28))
            if (flags & 0x01) != 0 { hasEncrypted = true }
            if p + 30 + nlen <= bytes.count {
                let name = String(bytes: bytes[(p + 30)..<(p + 30 + nlen)], encoding: .utf8) ?? ""
                if name == "pack.json" { hasPackJson = true }
                if name == "Accounts.txt" || name.hasSuffix("/Accounts.txt") { hasAccountsTxt = true }
            }
            count += 1
            totalUncompressed += usize
            // Cannot reliably advance past data descriptor entries without EOCD; scan next signature
            let searchStart = p + 30 + nlen + elen
            guard searchStart + 4 <= bytes.count else { break }
            if read32(bytes, p + 18) != 0 {
                let csize = Int(read32(bytes, p + 18))
                p = searchStart + csize
            } else {
                break
            }
        }

        return Summary(
            entryCount: count,
            hasPackJson: hasPackJson,
            hasAccountsTxt: hasAccountsTxt,
            hasEncryptedFlags: hasEncrypted,
            totalUncompressedBytes: totalUncompressed
        )
    }

    private static func read16(_ b: [UInt8], _ o: Int) -> UInt16 {
        UInt16(b[o]) | (UInt16(b[o + 1]) << 8)
    }

    private static func read32(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(b[o]) | (UInt32(b[o + 1]) << 8) | (UInt32(b[o + 2]) << 16) | (UInt32(b[o + 3]) << 24)
    }
}
