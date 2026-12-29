// SPDX-License-Identifier: GPL-3.0-only
//
// SCrypt.swift
// AegisCore
//
// Pure-Swift RFC 7914 scrypt implementation matching Aegis `crypto/bc/SCrypt.java`
// and `Salsa20Engine.java`.
// Includes Salsa20/8 core, BlockMix, ROMix, SMix, MFcrypt, PBKDF2-HMAC-SHA256 with 1 iteration.

import Foundation
import CommonCrypto

public enum SCryptError: Error, Equatable, LocalizedError {
    case invalidParameter(String)

    public var errorDescription: String? {
        switch self {
        case .invalidParameter(let message): return "Invalid scrypt parameter: \(message)"
        }
    }
}

/// Salsa20/8 and Salsa20/20 quarter-round core matching BouncyCastle `Salsa20Engine.java`.
public enum Salsa20Engine {
    @inline(__always)
    private static func rotl(_ value: UInt32, _ shift: UInt32) -> UInt32 {
        (value << shift) | (value >> (32 - shift))
    }

    /// Computes `salsaCore(rounds, input, output)` with 16 little-endian 32-bit words.
    public static func salsaCore(rounds: Int, input: UnsafePointer<UInt32>, output: UnsafeMutablePointer<UInt32>) {
        var x00 = input[0], x01 = input[1], x02 = input[2], x03 = input[3]
        var x04 = input[4], x05 = input[5], x06 = input[6], x07 = input[7]
        var x08 = input[8], x09 = input[9], x10 = input[10], x11 = input[11]
        var x12 = input[12], x13 = input[13], x14 = input[14], x15 = input[15]

        var i = rounds
        while i > 0 {
            // Column rounds
            x04 ^= rotl(x00 &+ x12, 7)
            x08 ^= rotl(x04 &+ x00, 9)
            x12 ^= rotl(x08 &+ x04, 13)
            x00 ^= rotl(x12 &+ x08, 18)

            x09 ^= rotl(x05 &+ x01, 7)
            x13 ^= rotl(x09 &+ x05, 9)
            x01 ^= rotl(x13 &+ x09, 13)
            x05 ^= rotl(x01 &+ x13, 18)

            x14 ^= rotl(x10 &+ x06, 7)
            x02 ^= rotl(x14 &+ x10, 9)
            x06 ^= rotl(x02 &+ x14, 13)
            x10 ^= rotl(x06 &+ x02, 18)

            x03 ^= rotl(x15 &+ x11, 7)
            x07 ^= rotl(x03 &+ x15, 9)
            x11 ^= rotl(x07 &+ x03, 13)
            x15 ^= rotl(x11 &+ x07, 18)

            // Row rounds
            x01 ^= rotl(x00 &+ x03, 7)
            x02 ^= rotl(x01 &+ x00, 9)
            x03 ^= rotl(x02 &+ x01, 13)
            x00 ^= rotl(x03 &+ x02, 18)

            x06 ^= rotl(x05 &+ x04, 7)
            x07 ^= rotl(x06 &+ x05, 9)
            x04 ^= rotl(x07 &+ x06, 13)
            x05 ^= rotl(x04 &+ x07, 18)

            x11 ^= rotl(x10 &+ x09, 7)
            x08 ^= rotl(x11 &+ x10, 9)
            x09 ^= rotl(x08 &+ x11, 13)
            x10 ^= rotl(x09 &+ x08, 18)

            x12 ^= rotl(x15 &+ x14, 7)
            x13 ^= rotl(x12 &+ x15, 9)
            x14 ^= rotl(x13 &+ x12, 13)
            x15 ^= rotl(x14 &+ x13, 18)

            i -= 2
        }

        output[0] = x00 &+ input[0]
        output[1] = x01 &+ input[1]
        output[2] = x02 &+ input[2]
        output[3] = x03 &+ input[3]
        output[4] = x04 &+ input[4]
        output[5] = x05 &+ input[5]
        output[6] = x06 &+ input[6]
        output[7] = x07 &+ input[7]
        output[8] = x08 &+ input[8]
        output[9] = x09 &+ input[9]
        output[10] = x10 &+ input[10]
        output[11] = x11 &+ input[11]
        output[12] = x12 &+ input[12]
        output[13] = x13 &+ input[13]
        output[14] = x14 &+ input[14]
        output[15] = x15 &+ input[15]
    }
}

/// Pure-Swift RFC 7914 scrypt KDF matching Aegis BouncyCastle port.
public enum SCrypt {
    /// Generates a derived key from password `P`, salt `S`, cost `N`, block size `r`, parallelization `p`, and length `dkLen`.
    public static func generate(
        password: Data,
        salt: Data,
        n: Int,
        r: Int,
        p: Int,
        dkLen: Int
    ) throws -> Data {
        if n <= 1 || (n & (n - 1)) != 0 {
            throw SCryptError.invalidParameter("Cost parameter N must be > 1 and a power of 2")
        }
        if r == 1 && n >= 65536 {
            throw SCryptError.invalidParameter("Cost parameter N must be < 65536 for r == 1")
        }
        if r < 1 {
            throw SCryptError.invalidParameter("Block size r must be >= 1")
        }
        let maxParallel = Int(Int32.max) / (128 * r * 8)
        if p < 1 || p > maxParallel {
            throw SCryptError.invalidParameter("Parallelization parameter p out of range")
        }
        if dkLen < 1 {
            throw SCryptError.invalidParameter("Derived key length dkLen must be >= 1")
        }
        return mfCrypt(password: password, salt: salt, n: n, r: r, p: p, dkLen: dkLen)
    }

    private static func mfCrypt(
        password: Data,
        salt: Data,
        n: Int,
        r: Int,
        p: Int,
        dkLen: Int
    ) -> Data {
        let blockByteLen = r * 128
        var blockBytes = singleIterationPBKDF2(password: password, salt: salt, dkLen: p * blockByteLen)
        let totalWords = blockBytes.count / 4
        var words = [UInt32](repeating: 0, count: totalWords)

        blockBytes.withUnsafeBytes { raw in
            let bound = raw.bindMemory(to: UInt32.self)
            for idx in 0..<totalWords {
                words[idx] = UInt32(littleEndian: bound[idx])
            }
        }

        let wordsPerBlock = blockByteLen / 4
        var blockOffset = 0
        while blockOffset < totalWords {
            smix(&words, offset: blockOffset, n: n, r: r)
            blockOffset += wordsPerBlock
        }

        for idx in 0..<totalWords {
            let le = words[idx].littleEndian
            withUnsafeBytes(of: le) { src in
                let dstStart = idx * 4
                blockBytes[dstStart] = src[0]
                blockBytes[dstStart + 1] = src[1]
                blockBytes[dstStart + 2] = src[2]
                blockBytes[dstStart + 3] = src[3]
            }
        }

        return singleIterationPBKDF2(password: password, salt: blockBytes, dkLen: dkLen)
    }

    private static func singleIterationPBKDF2(password: Data, salt: Data, dkLen: Int) -> Data {
        var derived = Data(count: dkLen)
        let result: Int32 = derived.withUnsafeMutableBytes { derivedPtr in
            password.withUnsafeBytes { pwPtr in
                salt.withUnsafeBytes { saltPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwPtr.bindMemory(to: Int8.self).baseAddress,
                        password.count,
                        saltPtr.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        1,
                        derivedPtr.bindMemory(to: UInt8.self).baseAddress,
                        dkLen
                    )
                }
            }
        }
        precondition(result == kCCSuccess, "PBKDF2-HMAC-SHA256 failed with status \(result)")
        return derived
    }

    private static func smix(_ b: inout [UInt32], offset: Int, n: Int, r: Int) {
        let blockCount = r * 32 // uint32 words per 128*r-byte block
        var x = [UInt32](repeating: 0, count: blockCount)
        var y = [UInt32](repeating: 0, count: blockCount)
        var v = [UInt32](repeating: 0, count: n * blockCount)
        var x1 = [UInt32](repeating: 0, count: 16)
        var x2 = [UInt32](repeating: 0, count: 16)

        for i in 0..<blockCount {
            x[i] = b[offset + i]
        }

        var voff = 0
        var i = 0
        while i < n {
            for k in 0..<blockCount {
                v[voff + k] = x[k]
            }
            voff += blockCount
            blockMix(&x, &x1, &x2, &y, r: r)
            i += 1
        }

        let mask = UInt32(n - 1)
        i = 0
        while i < n {
            let j = Int(x[blockCount - 16] & mask)
            let vBase = j * blockCount
            for k in 0..<blockCount {
                y[k] = x[k] ^ v[vBase + k]
            }
            blockMix(&y, &x1, &x2, &x, r: r)
            i += 1
        }

        for k in 0..<blockCount {
            b[offset + k] = x[k]
        }
        // Best-effort zeroing of sensitive state
        for k in 0..<v.count { v[k] = 0 }
        for k in 0..<x.count { x[k] = 0 }
    }

    private static func blockMix(
        _ input: inout [UInt32],
        _ x1: inout [UInt32],
        _ x2: inout [UInt32],
        _ output: inout [UInt32],
        r: Int
    ) {
        let len = input.count
        let start = len - 16
        for k in 0..<16 {
            x1[k] = input[start + k]
        }

        var bOff = 0
        var yOff = 0
        let halfLen = len >> 1
        var remaining = 2 * r

        input.withUnsafeBufferPointer { inBuf in
            x1.withUnsafeMutableBufferPointer { x1Buf in
                x2.withUnsafeMutableBufferPointer { x2Buf in
                    output.withUnsafeMutableBufferPointer { outBuf in
                        let x1Ptr = x1Buf.baseAddress!
                        let x2Ptr = x2Buf.baseAddress!
                        let outPtr = outBuf.baseAddress!
                        let inPtr = inBuf.baseAddress!

                        while remaining > 0 {
                            for k in 0..<16 {
                                x2Ptr[k] = x1Ptr[k] ^ inPtr[bOff + k]
                            }
                            Salsa20Engine.salsaCore(rounds: 8, input: x2Ptr, output: x1Ptr)
                            for k in 0..<16 {
                                outPtr[yOff + k] = x1Ptr[k]
                            }
                            yOff = halfLen + bOff - yOff
                            bOff += 16
                            remaining -= 1
                        }
                    }
                }
            }
        }
    }
}
