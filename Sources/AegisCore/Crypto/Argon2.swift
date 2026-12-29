// SPDX-License-Identifier: GPL-3.0-only
//
// Argon2.swift
// AegisCore
//
// Pure-Swift RFC 9106 Argon2 (Argon2d / Argon2i / Argon2id, version 0x13 and 0x10)
// with RFC 7693 BLAKE2b hash and variable-length hash H'.

import Foundation

/// Pure-Swift RFC 7693 BLAKE2b implementation.
public enum Blake2b {
    private static let iv: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
    ]

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 - n))
    }

    @inline(__always)
    private static func g(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotr64(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d]
        v[b] = rotr64(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotr64(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotr64(v[b] ^ v[c], 63)
    }

    private static func compress(h: inout [UInt64], block: [UInt64], t0: UInt64, t1: UInt64, isLast: Bool) {
        var v = [UInt64](repeating: 0, count: 16)
        for i in 0..<8 {
            v[i] = h[i]
            v[i + 8] = iv[i]
        }
        v[12] ^= t0
        v[13] ^= t1
        if isLast {
            v[14] ^= UInt64.max
        }

        for round in 0..<12 {
            let s = sigma[round]
            g(&v, 0, 4, 8, 12, block[s[0]], block[s[1]])
            g(&v, 1, 5, 9, 13, block[s[2]], block[s[3]])
            g(&v, 2, 6, 10, 14, block[s[4]], block[s[5]])
            g(&v, 3, 7, 11, 15, block[s[6]], block[s[7]])
            g(&v, 0, 5, 10, 15, block[s[8]], block[s[9]])
            g(&v, 1, 6, 11, 12, block[s[10]], block[s[11]])
            g(&v, 2, 7, 8, 13, block[s[12]], block[s[13]])
            g(&v, 3, 4, 9, 14, block[s[14]], block[s[15]])
        }

        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }

    /// Computes BLAKE2b digest of arbitrary output length (1...64 bytes).
    public static func hash(data: Data, outputLength: Int) -> Data {
        precondition(outputLength > 0 && outputLength <= 64, "BLAKE2b output length must be 1...64")
        var h = iv
        h[0] ^= 0x01010000 ^ UInt64(outputLength)

        let bytes = [UInt8](data)
        var offset = 0
        var t0: UInt64 = 0
        var t1: UInt64 = 0

        // Process all full 128-byte blocks except the last
        while bytes.count - offset > 128 {
            var block = [UInt64](repeating: 0, count: 16)
            for i in 0..<16 {
                var word: UInt64 = 0
                let base = offset + i * 8
                for j in 0..<8 {
                    word |= UInt64(bytes[base + j]) << UInt64(j * 8)
                }
                block[i] = word
            }
            let oldT0 = t0
            t0 = t0 &+ 128
            if t0 < oldT0 { t1 = t1 &+ 1 }
            compress(h: &h, block: block, t0: t0, t1: t1, isLast: false)
            offset += 128
        }

        // Final block (0...128 bytes)
        var lastBlock = [UInt64](repeating: 0, count: 16)
        let rem = bytes.count - offset
        if rem > 0 {
            var padded = [UInt8](repeating: 0, count: 128)
            for i in 0..<rem {
                padded[i] = bytes[offset + i]
            }
            for i in 0..<16 {
                var word: UInt64 = 0
                let base = i * 8
                for j in 0..<8 {
                    word |= UInt64(padded[base + j]) << UInt64(j * 8)
                }
                lastBlock[i] = word
            }
        }
        let oldT0 = t0
        t0 = t0 &+ UInt64(rem)
        if t0 < oldT0 { t1 = t1 &+ 1 }
        compress(h: &h, block: lastBlock, t0: t0, t1: t1, isLast: true)

        var out = [UInt8](repeating: 0, count: outputLength)
        for i in 0..<outputLength {
            let word = h[i / 8]
            out[i] = UInt8((word >> UInt64((i % 8) * 8)) & 0xFF)
        }
        return Data(out)
    }
}

/// Pure-Swift Argon2 implementation conforming to RFC 9106.
public enum Argon2 {
    public static func derive(
        password: Data,
        salt: Data,
        memoryKB: Int,
        iterations: Int,
        parallelism: Int,
        tagLength: Int,
        type: Argon2Type = .id,
        version: UInt32 = 0x13
    ) throws -> Data {
        precondition(iterations >= 1, "Argon2 iterations must be >= 1")
        precondition(parallelism >= 1, "Argon2 parallelism must be >= 1")
        precondition(tagLength >= 4, "Argon2 tag length must be >= 4")
        precondition(memoryKB >= 8 * parallelism, "Argon2 memory must be >= 8*p")

        let lanes = parallelism
        let memoryBlocks = 4 * lanes * (memoryKB / (4 * lanes))
        let laneLength = memoryBlocks / lanes
        let segmentLength = laneLength / 4

        // H0 = BLAKE2b-512(LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(v) || LE32(y) || LE32(len(P)) || P || LE32(len(S)) || S || LE32(len(K)) || K || LE32(len(X)) || X)
        var h0Input = Data()
        h0Input.appendLE32(UInt32(lanes))
        h0Input.appendLE32(UInt32(tagLength))
        h0Input.appendLE32(UInt32(memoryKB))
        h0Input.appendLE32(UInt32(iterations))
        h0Input.appendLE32(version)
        h0Input.appendLE32(type.rawValue)
        h0Input.appendLE32(UInt32(password.count))
        h0Input.append(password)
        h0Input.appendLE32(UInt32(salt.count))
        h0Input.append(salt)
        h0Input.appendLE32(0) // secret key length
        h0Input.appendLE32(0) // associated data length

        let h0 = [UInt8](Blake2b.hash(data: h0Input, outputLength: 64))

        // Allocate memory: memoryBlocks * 128 UInt64 words (each block = 1024 bytes)
        let wordsPerBlock = 128
        var memory = [UInt64](repeating: 0, count: memoryBlocks * wordsPerBlock)

        // Initialize first two blocks of each lane
        for lane in 0..<lanes {
            for col in 0..<2 {
                var seed = Data()
                seed.append(contentsOf: h0)
                seed.appendLE32(UInt32(col))
                seed.appendLE32(UInt32(lane))
                let blockBytes = hPrime(data: seed, outLen: 1024)
                let blockWords = bytesToWords(blockBytes)
                let base = (lane * laneLength + col) * wordsPerBlock
                for i in 0..<wordsPerBlock {
                    memory[base + i] = blockWords[i]
                }
            }
        }

        // Fill passes
        let zeroBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        var inputBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        var addressBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        var prevBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        var refBlock = [UInt64](repeating: 0, count: wordsPerBlock)

        for pass in 0..<iterations {
            for slice in 0..<4 {
                let dataIndependent = (type == .i) || (type == .id && pass == 0 && slice < 2)
                let startingIndex = (pass == 0 && slice == 0) ? 2 : 0

                for lane in 0..<lanes {
                    if dataIndependent {
                        for i in 0..<wordsPerBlock { inputBlock[i] = 0 }
                        inputBlock[0] = UInt64(pass)
                        inputBlock[1] = UInt64(lane)
                        inputBlock[2] = UInt64(slice)
                        inputBlock[3] = UInt64(memoryBlocks)
                        inputBlock[4] = UInt64(iterations)
                        inputBlock[5] = UInt64(type.rawValue)
                        if pass == 0 && slice == 0 {
                            addressBlock = nextAddresses(inputBlock: &inputBlock, zeroBlock: zeroBlock)
                        }
                    }

                    var index = startingIndex
                    while index < segmentLength {
                        if dataIndependent && (index % 128 == 0) {
                            addressBlock = nextAddresses(inputBlock: &inputBlock, zeroBlock: zeroBlock)
                        }

                        let colInLane = slice * segmentLength + index
                        let prevCol = (colInLane == 0) ? (laneLength - 1) : (colInLane - 1)
                        let prevAddr = (lane * laneLength + prevCol) * wordsPerBlock
                        for i in 0..<wordsPerBlock {
                            prevBlock[i] = memory[prevAddr + i]
                        }

                        let pseudoRand: UInt64
                        if dataIndependent {
                            pseudoRand = addressBlock[index % 128]
                        } else {
                            pseudoRand = prevBlock[0]
                        }

                        let j1 = pseudoRand & 0xFFFF_FFFF
                        let j2 = pseudoRand >> 32

                        let refLane: Int
                        if pass == 0 && slice == 0 {
                            refLane = lane
                        } else {
                            refLane = Int(j2 % UInt64(lanes))
                        }

                        let sameLane = (refLane == lane)
                        let refAreaSize: Int
                        if pass == 0 {
                            if slice == 0 {
                                refAreaSize = index - 1
                            } else if sameLane {
                                refAreaSize = slice * segmentLength + index - 1
                            } else {
                                refAreaSize = slice * segmentLength + (index == 0 ? -1 : 0)
                            }
                        } else {
                            if sameLane {
                                refAreaSize = laneLength - segmentLength + index - 1
                            } else {
                                refAreaSize = laneLength - segmentLength + (index == 0 ? -1 : 0)
                            }
                        }

                        let startPos: Int
                        if pass != 0 && slice != 3 {
                            startPos = (slice + 1) * segmentLength
                        } else {
                            startPos = 0
                        }

                        let x = (j1 &* j1) >> 32
                        let relPosRaw = (UInt64(refAreaSize) * x) >> 32
                        let relPos = UInt64(refAreaSize) - 1 - relPosRaw
                        let refCol = (startPos + Int(relPos)) % laneLength

                        let refAddr = (refLane * laneLength + refCol) * wordsPerBlock
                        for i in 0..<wordsPerBlock {
                            refBlock[i] = memory[refAddr + i]
                        }

                        let curAddr = (lane * laneLength + colInLane) * wordsPerBlock
                        let withXor = pass != 0
                        fillBlock(
                            prev: prevBlock,
                            ref: refBlock,
                            next: &memory,
                            nextOffset: curAddr,
                            withXor: withXor
                        )

                        index += 1
                    }
                }
            }
        }

        // Final block = XOR of last block in each lane
        var finalBlock = [UInt64](repeating: 0, count: wordsPerBlock)
        for lane in 0..<lanes {
            let base = (lane * laneLength + laneLength - 1) * wordsPerBlock
            for i in 0..<wordsPerBlock {
                finalBlock[i] ^= memory[base + i]
            }
        }

        let finalBytes = wordsToBytes(finalBlock)
        return hPrime(data: finalBytes, outLen: tagLength)
    }

    private static func nextAddresses(inputBlock: inout [UInt64], zeroBlock: [UInt64]) -> [UInt64] {
        inputBlock[6] &+= 1
        var addressBlock = [UInt64](repeating: 0, count: 128)
        var tmp = [UInt64](repeating: 0, count: 128)

        fillBlock(prev: zeroBlock, ref: inputBlock, next: &addressBlock, nextOffset: 0, withXor: false)
        for i in 0..<128 { tmp[i] = addressBlock[i] }
        fillBlock(prev: zeroBlock, ref: tmp, next: &addressBlock, nextOffset: 0, withXor: false)
        return addressBlock
    }

    private static func fillBlock(
        prev: [UInt64],
        ref: [UInt64],
        next: inout [UInt64],
        nextOffset: Int,
        withXor: Bool
    ) {
        var r = [UInt64](repeating: 0, count: 128)
        var z = [UInt64](repeating: 0, count: 128)

        for i in 0..<128 {
            let x = prev[i] ^ ref[i]
            r[i] = x
            z[i] = x ^ (withXor ? next[nextOffset + i] : 0)
        }

        // Apply permutation P to rows (8 rows of 16 words) in-place on z
        for row in 0..<8 {
            let b = row * 16
            blake2RoundInPlace(&z,
                               b + 0, b + 1, b + 2, b + 3,
                               b + 4, b + 5, b + 6, b + 7,
                               b + 8, b + 9, b + 10, b + 11,
                               b + 12, b + 13, b + 14, b + 15)
        }

        // Apply permutation P to columns (8 columns of 16 words) in-place on z
        for col in 0..<8 {
            let c0 = 2 * col
            blake2RoundInPlace(&z,
                               c0,
                               c0 + 1,
                               16 + c0,
                               16 + c0 + 1,
                               32 + c0,
                               32 + c0 + 1,
                               48 + c0,
                               48 + c0 + 1,
                               64 + c0,
                               64 + c0 + 1,
                               80 + c0,
                               80 + c0 + 1,
                               96 + c0,
                               96 + c0 + 1,
                               112 + c0,
                               112 + c0 + 1)
        }

        for i in 0..<128 {
            next[nextOffset + i] = z[i] ^ r[i]
        }
    }

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 - n))
    }

    @inline(__always)
    private static func fBlaMka(_ x: UInt64, _ y: UInt64) -> UInt64 {
        let m = (x & 0xFFFF_FFFF) &* (y & 0xFFFF_FFFF)
        return x &+ y &+ (m << 1)
    }

    @inline(__always)
    private static func gb(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        v[a] = fBlaMka(v[a], v[b])
        v[d] = rotr64(v[d] ^ v[a], 32)
        v[c] = fBlaMka(v[c], v[d])
        v[b] = rotr64(v[b] ^ v[c], 24)
        v[a] = fBlaMka(v[a], v[b])
        v[d] = rotr64(v[d] ^ v[a], 16)
        v[c] = fBlaMka(v[c], v[d])
        v[b] = rotr64(v[b] ^ v[c], 63)
    }

    private static func blake2RoundInPlace(
        _ z: inout [UInt64],
        _ i0: Int, _ i1: Int, _ i2: Int, _ i3: Int,
        _ i4: Int, _ i5: Int, _ i6: Int, _ i7: Int,
        _ i8: Int, _ i9: Int, _ i10: Int, _ i11: Int,
        _ i12: Int, _ i13: Int, _ i14: Int, _ i15: Int
    ) {
        gb(&z, i0, i4, i8, i12)
        gb(&z, i1, i5, i9, i13)
        gb(&z, i2, i6, i10, i14)
        gb(&z, i3, i7, i11, i15)
        gb(&z, i0, i5, i10, i15)
        gb(&z, i1, i6, i11, i12)
        gb(&z, i2, i7, i8, i13)
        gb(&z, i3, i4, i9, i14)
    }

    private static func hPrime(data: Data, outLen: Int) -> Data {
        if outLen <= 64 {
            var input = Data()
            input.appendLE32(UInt32(outLen))
            input.append(data)
            return Blake2b.hash(data: input, outputLength: outLen)
        }
        var input = Data()
        input.appendLE32(UInt32(outLen))
        input.append(data)

        let r = (outLen + 31) / 32 - 2
        var out = Data()
        var v = Blake2b.hash(data: input, outputLength: 64)
        out.append(v.prefix(32))
        for _ in 1..<r {
            v = Blake2b.hash(data: v, outputLength: 64)
            out.append(v.prefix(32))
        }
        let lastLen = outLen - 32 * r
        let last = Blake2b.hash(data: v, outputLength: lastLen)
        out.append(last)
        return out
    }

    private static func bytesToWords(_ data: Data) -> [UInt64] {
        var words = [UInt64](repeating: 0, count: data.count / 8)
        let bytes = [UInt8](data)
        for i in 0..<words.count {
            var w: UInt64 = 0
            let base = i * 8
            for j in 0..<8 {
                w |= UInt64(bytes[base + j]) << UInt64(j * 8)
            }
            words[i] = w
        }
        return words
    }

    private static func wordsToBytes(_ words: [UInt64]) -> Data {
        var out = Data(count: words.count * 8)
        for (idx, w) in words.enumerated() {
            let base = idx * 8
            for j in 0..<8 {
                out[base + j] = UInt8((w >> UInt64(j * 8)) & 0xFF)
            }
        }
        return out
    }
}

private extension Data {
    mutating func appendLE32(_ value: UInt32) {
        var le = value.littleEndian
        let bytes = Swift.withUnsafeBytes(of: &le) { Data($0) }
        append(bytes)
    }
}
