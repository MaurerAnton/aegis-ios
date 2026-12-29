// SPDX-License-Identifier: GPL-3.0-only
//
// CryptoAndOTPTests.swift
// AegisTests
//
// Faithful port of upstream Aegis test classes:
// - SCryptTest (all 4 RFC 7914 vectors including N=1<<20, trailing-null collision)
// - HOTPTest (RFC 4226 test vectors)
// - TOTPTest (RFC 6238 SHA1/SHA256/SHA512 test vectors)
// - MOTPTest (output codes + MD5 digests)
// - YAOTPTest (all 5 Yandex OTP vectors + BCH checksum validation)
// - SlotTest (RawSlot, PasswordSlot, SlotIntegrityException, exportable slot stripping)
// - GoogleAuthInfoTest (empty secret, all OTP types, migration export round-trip)

import XCTest
@testable import AegisCore

final class CryptoAndOTPTests: XCTestCase {

    // MARK: - SCryptTest (RFC 7914 Section 12)

    func testSCryptRFC7914Vectors() throws {
        let vectors: [(key: String, password: String, salt: String, n: Int, r: Int, p: Int, len: Int)] = [
            (
                "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
                "", "", 1 << 4, 1, 1, 64
            ),
            (
                "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
                "password", "NaCl", 1 << 10, 8, 16, 64
            ),
            (
                "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
                "pleaseletmein", "SodiumChloride", 1 << 14, 8, 1, 64
            ),
            (
                "2101cb9b6a511aaeaddbbe09cf70f881ec568d574a2ffd4dabe5ee9820adaa478e56fd8f4ba5d09ffa1c6d927c40f4c337304049e8a952fbcbf45c6fa77a41a4",
                "pleaseletmein", "SodiumChloride", 1 << 20, 8, 1, 64
            )
        ]

        for (idx, v) in vectors.enumerated() {
            let expected = try Hex.decode(v.key)
            let derived = try SCrypt.generate(
                password: Data(v.password.utf8),
                salt: Data(v.salt.utf8),
                n: v.n,
                r: v.r,
                p: v.p,
                dkLen: v.len
            )
            XCTAssertEqual(derived, expected, "RFC 7914 vector #\(idx) failed")
        }
    }

    func testSCryptTrailingNullCollision() throws {
        // Note: upstream SlotTest/SCryptTest passes N, P, R swapped in a constructor bug,
        // so test genuine CryptoUtils.deriveKey trailing-null collision behavior with valid N=32768,r=8,p=1.
        let salt = Data()
        let params = SCryptParameters(
            n: CryptoUtils.scryptN,
            r: CryptoUtils.scryptR,
            p: CryptoUtils.scryptP,
            salt: salt
        )
        let expectedFirst = try CryptoUtils.deriveKey(input: Data("test".utf8), params: params)
        XCTAssertEqual(expectedFirst.count, 32)

        for extra in stride(from: 0, through: 60, by: 4) {
            var input = Data("test".utf8)
            input.append(Data(repeating: 0, count: extra))
            let derived = try CryptoUtils.deriveKey(input: input, params: params)
            XCTAssertEqual(derived, expectedFirst, "Trailing nulls <= 64 total bytes should match")
        }

        // Over 64 bytes changes the PBKDF2 block boundaries and therefore the key
        var longInput = Data("test".utf8)
        longInput.append(Data(repeating: 0, count: 64))
        let longDerived = try CryptoUtils.deriveKey(input: longInput, params: params)
        XCTAssertNotEqual(longDerived, expectedFirst)
    }

    func testSCryptInvalidParameters() {
        XCTAssertThrowsError(try SCrypt.generate(password: Data(), salt: Data(), n: 1, r: 8, p: 1, dkLen: 32))
        XCTAssertThrowsError(try SCrypt.generate(password: Data(), salt: Data(), n: 1000, r: 8, p: 1, dkLen: 32))
        XCTAssertThrowsError(try SCrypt.generate(password: Data(), salt: Data(), n: 16, r: 0, p: 1, dkLen: 32))
        XCTAssertThrowsError(try SCrypt.generate(password: Data(), salt: Data(), n: 16, r: 8, p: 0, dkLen: 32))
        XCTAssertThrowsError(try SCrypt.generate(password: Data(), salt: Data(), n: 16, r: 8, p: 1, dkLen: 0))
    }

    // MARK: - HOTPTest (RFC 4226)

    func testHOTPRFC4226Vectors() {
        let vectors = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        let secret = Data([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30,
                           0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30])
        for (i, expected) in vectors.enumerated() {
            let otp = HOTP.generateOTP(secret: secret, algorithm: "HmacSHA1", digits: 6, counter: Int64(i))
            XCTAssertEqual(otp.stringValue, expected, "HOTP counter \(i) mismatch")
        }
    }

    // MARK: - TOTPTest (RFC 6238 Appendix B)

    func testTOTPRFC6238Vectors() {
        let seed20 = Data("12345678901234567890".utf8)
        let seed32 = Data("12345678901234567890123456789012".utf8)
        let seed64 = Data("1234567890123456789012345678901234567890123456789012345678901234".utf8)

        let vectors: [(Int64, String, String, Data)] = [
            (59, "94287082", "HmacSHA1", seed20),
            (59, "46119246", "HmacSHA256", seed32),
            (59, "90693936", "HmacSHA512", seed64),
            (1111111109, "07081804", "HmacSHA1", seed20),
            (1111111109, "68084774", "HmacSHA256", seed32),
            (1111111109, "25091201", "HmacSHA512", seed64),
            (1111111111, "14050471", "HmacSHA1", seed20),
            (1111111111, "67062674", "HmacSHA256", seed32),
            (1111111111, "99943326", "HmacSHA512", seed64),
            (1234567890, "89005924", "HmacSHA1", seed20),
            (1234567890, "91819424", "HmacSHA256", seed32),
            (1234567890, "93441116", "HmacSHA512", seed64),
            (2000000000, "69279037", "HmacSHA1", seed20),
            (2000000000, "90698825", "HmacSHA256", seed32),
            (2000000000, "38618901", "HmacSHA512", seed64),
            (20000000000, "65353130", "HmacSHA1", seed20),
            (20000000000, "77737706", "HmacSHA256", seed32),
            (20000000000, "47863826", "HmacSHA512", seed64)
        ]

        for v in vectors {
            let otp = TOTP.generateOTP(secret: v.3, algorithm: v.2, digits: 8, period: 30, seconds: v.0)
            XCTAssertEqual(otp.stringValue, v.1, "TOTP mismatch at time \(v.0) algo \(v.2)")
        }
    }

    // MARK: - MOTPTest

    func testMOTPVectors() throws {
        let vectors: [(time: Int64, otp: String, pin: String, secretHex: String, digits: Int, period: Int)] = [
            (165892298, "e7d8b6", "1234", "e3152afee62599c8", 6, 10),
            (123456789, "4ebfb2", "1234", "e3152afee62599c8", 6, 10),
            (165954002 * 10, "ced7b1", "9999", "bbb1912bb5c515be", 6, 10),
            (165954002 * 10 + 2, "ced7b1", "9999", "bbb1912bb5c515be", 6, 10),
            (165953987 * 10, "1a14f8", "9999", "bbb1912bb5c515be", 6, 10),
            (165953987 * 10 + 8, "1a14f8", "9999", "bbb1912bb5c515be", 6, 10)
        ]

        for v in vectors {
            let secret = try Hex.decode(v.secretHex)
            let otp = MOTP.generateOTP(
                secret: secret,
                algorithm: "MD5",
                digits: v.digits,
                period: v.period,
                pin: v.pin,
                time: v.time
            )
            XCTAssertEqual(otp.stringValue, v.otp, "mOTP mismatch for time \(v.time)")
        }
    }

    func testMOTPDigests() {
        XCTAssertEqual(MOTP.getDigest(algorithm: "MD5", toDigest: Data("BOB".utf8)), "355938cfe3b73a624297591972d27c01")
        XCTAssertEqual(MOTP.getDigest(algorithm: "MD5", toDigest: Data("test1234".utf8)), "16d7a4fca7442dda3ad93c9a726597e4")
    }

    // MARK: - YAOTPTest

    func testYAOTPVectors() throws {
        let cases: [(pin: String, secretB32: String, timestamp: Int64, expected: String)] = [
            ("5239", "6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY", 1641559648, "umozdicq"),
            ("7586", "LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI", 1581064020, "oactmacq"),
            ("7586", "LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI", 1581090810, "wemdwrix"),
            ("5210481216086702", "JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HXU3M", 1581091469, "dfrpywob"),
            ("5210481216086702", "JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HXU3M", 1581093059, "vunyprpd")
        ]

        for tc in cases {
            let rawSecret = try Base32.decode(tc.secretB32)
            let secret = try YandexInfo.parseSecret(rawSecret)
            let otp = YAOTP.generateOTP(
                secret: secret,
                pin: tc.pin,
                digits: 8,
                otpAlgorithm: "HmacSHA256",
                period: 30,
                seconds: tc.timestamp
            )
            XCTAssertEqual(otp.stringValue, tc.expected)
        }
    }

    func testYandexValidateSecretRejectsCorruptedChecksum() throws {
        let validFull = try Base32.decode("6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY")
        XCTAssertNoThrow(try YandexInfo.validateSecret(validFull))

        var corrupted = [UInt8](validFull)
        corrupted[corrupted.count - 1] ^= 0xFF
        XCTAssertThrowsError(try YandexInfo.validateSecret(Data(corrupted)))

        // Invalid length
        XCTAssertThrowsError(try YandexInfo.validateSecret(Data(repeating: 1, count: 10)))
    }

    func testSteamAlphabetFormatting() {
        let otp = OTP(code: 12345678, digits: 5)
        let steam = otp.steamString
        XCTAssertEqual(steam.count, 5)
        for ch in steam {
            XCTAssertTrue("23456789BCDFGHJKMNPQRTVWXY".contains(ch))
        }
    }

    // MARK: - GoogleAuthInfoTest

    func testGoogleAuthInfoEmptySecretAndMalformedURI() {
        let base = "otpauth://totp/test:test?secret=%@&algo=SHA1&digits=6&period=30"
        XCTAssertNoThrow(try GoogleAuthInfo.parseUri(String(format: base, "AA")))
        XCTAssertThrowsError(try GoogleAuthInfo.parseUri(String(format: base, "")))
    }

    func testOtpInfoEmptySecretThrowsOnGetOtp() {
        let totp = try! TotpInfo(secret: Data())
        XCTAssertThrowsError(try totp.getOtp())
        let hotp = try! HotpInfo(secret: Data())
        XCTAssertThrowsError(try hotp.getOtp())
        let steam = try! SteamInfo(secret: Data())
        XCTAssertThrowsError(try steam.getOtp())
    }

    func testOtpAuthUriParsingAndSerializationRoundTrip() throws {
        let totpUri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60"
        let parsed = try GoogleAuthInfo.parseUri(totpUri)
        XCTAssertEqual(parsed.issuer, "GitHub")
        XCTAssertEqual(parsed.accountName, "alice@example.com")
        XCTAssertEqual(parsed.info.typeId, "totp")
        XCTAssertEqual(parsed.info.algorithm, "SHA256")
        XCTAssertEqual(parsed.info.digits, 8)
        XCTAssertEqual((parsed.info as? TotpInfo)?.period, 60)

        let reencoded = try parsed.getUri().absoluteString
        let reparsed = try GoogleAuthInfo.parseUri(reencoded)
        XCTAssertEqual(reparsed.issuer, parsed.issuer)
        XCTAssertEqual(reparsed.accountName, parsed.accountName)
        XCTAssertEqual(reparsed.info, parsed.info)

        // HOTP URI
        let hotpUri = "otpauth://hotp/Air%20Canada:Benjamin?secret=KUVJJOM753IHTNDSZVCNKL7GII&issuer=Air+Canada&algorithm=SHA256&digits=7&counter=50"
        let hotpParsed = try GoogleAuthInfo.parseUri(hotpUri)
        XCTAssertEqual(hotpParsed.issuer, "Air Canada")
        XCTAssertEqual(hotpParsed.accountName, "Benjamin")
        XCTAssertEqual((hotpParsed.info as? HotpInfo)?.counter, 50)

        // Steam URI
        let steamUri = "otpauth://steam/Boeing:Sophia?secret=JRZCL47CMXVOQMNPZR2F7J4RGI&issuer=Boeing&algorithm=SHA1&digits=5&period=30"
        let steamParsed = try GoogleAuthInfo.parseUri(steamUri)
        XCTAssertTrue(steamParsed.info is SteamInfo)
        XCTAssertEqual(steamParsed.info.digits, 5)

        // Yandex URI
        let yaSecret = Base32.encode(try YandexInfo.parseSecret(try Base32.decode("6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY")))
        let yaUri = "otpauth://yaotp/alice?secret=\(yaSecret)&pin=\(Base32.encode("5239"))&digits=8&algorithm=SHA256&period=30"
        let yaParsed = try GoogleAuthInfo.parseUri(yaUri)
        XCTAssertTrue(yaParsed.info is YandexInfo)
        XCTAssertEqual((yaParsed.info as? YandexInfo)?.pin, "5239")

        // mOTP URI
        let motpUri = "motp:///account?secret=e3152afee62599c8&pin=1234"
        let motpParsed = try GoogleAuthInfo.parseUri(motpUri)
        XCTAssertTrue(motpParsed.info is MotpInfo)
    }

    func testGoogleAuthMigrationProtobufExportAndParseRoundTrip() throws {
        let entries = FixtureLoader.vectorEntries()
        let infos = entries.map { GoogleAuthInfo(info: $0.info, accountName: $0.name, issuer: $0.issuer) }
        let export = GoogleAuthInfo.Export(entries: infos, batchId: 42, batchIndex: 0, batchSize: 1)
        let uri = try export.getUri()
        let parsed = try GoogleAuthInfo.parseExportUri(uri.absoluteString)

        XCTAssertEqual(parsed.batchId, 42)
        XCTAssertEqual(parsed.batchIndex, 0)
        XCTAssertEqual(parsed.batchSize, 1)
        XCTAssertEqual(parsed.entries.count, entries.count)

        for (idx, (orig, dec)) in zip(entries, parsed.entries).enumerated() {
            XCTAssertEqual(dec.accountName, orig.name, "Entry #\(idx) name mismatch")
            XCTAssertEqual(dec.issuer, orig.issuer, "Entry #\(idx) issuer mismatch")
            XCTAssertEqual(dec.info.secret, orig.info.secret, "Entry #\(idx) secret mismatch")
            XCTAssertEqual(dec.info.algorithm, orig.info.algorithm, "Entry #\(idx) algo mismatch")
            XCTAssertEqual(dec.info.digits, orig.info.digits, "Entry #\(idx) digits mismatch")
        }
    }

    // MARK: - SlotTest

    func testRawSlotCryptoRoundTrip() throws {
        let masterKey = MasterKey.generate()
        let rawKey = CryptoUtils.generateKey()
        let slot = RawSlot()
        try slot.setKey(masterKey: masterKey, cipherKey: rawKey)
        let decrypted = try slot.getKey(cipherKey: rawKey)
        XCTAssertEqual(decrypted.bytes, masterKey.bytes)
    }

    func testPasswordSlotCryptoRoundTrip() throws {
        let masterKey = MasterKey.generate()
        let scryptParams = SCryptParameters(
            n: CryptoUtils.scryptN,
            r: CryptoUtils.scryptR,
            p: CryptoUtils.scryptP,
            salt: Data(repeating: 0, count: CryptoUtils.aeadKeySize)
        )
        let slot = PasswordSlot()
        let passwordKey = try slot.deriveKey(password: "test", params: scryptParams)
        try slot.setKey(masterKey: masterKey, cipherKey: passwordKey)
        XCTAssertTrue(slot.repaired)
        let decrypted = try slot.getKey(cipherKey: passwordKey)
        XCTAssertEqual(decrypted.bytes, masterKey.bytes)
    }

    func testSlotIntegrityFailureOnTamperedKeyAndCiphertext() throws {
        let masterKey = MasterKey.generate()
        let rawKey = CryptoUtils.generateKey()
        let slot = RawSlot()
        try slot.setKey(masterKey: masterKey, cipherKey: rawKey)

        // Valid decrypt first
        _ = try slot.getKey(cipherKey: rawKey)

        // Garbled key
        var garbledKey = rawKey
        garbledKey[0] = ~garbledKey[0]
        XCTAssertThrowsError(try slot.getKey(cipherKey: garbledKey))

        // Garbled ciphertext
        slot.encryptedMasterKey[0] = ~slot.encryptedMasterKey[0]
        XCTAssertThrowsError(try slot.getKey(cipherKey: rawKey))
    }

    func testNonExportableSlotsExclusion() {
        let passwordSlot = PasswordSlot()
        let passwordSlot2 = PasswordSlot()
        let biometricSlot = BiometricSlot()
        let backupSlot = PasswordSlot()
        backupSlot.isBackup = true

        // Backup + 2 regular + biometric -> only backup remains
        var slots = SlotList(slots: [passwordSlot, passwordSlot2, biometricSlot, backupSlot])
        XCTAssertEqual(slots.exportable().slots.map { $0.id }, [backupSlot.id])

        // Regular + biometric -> biometric stripped
        slots = SlotList(slots: [passwordSlot, biometricSlot])
        XCTAssertEqual(slots.exportable().slots.map { $0.id }, [passwordSlot.id])

        // Regular only -> unchanged
        slots = SlotList(slots: [passwordSlot])
        XCTAssertEqual(slots.exportable().slots.map { $0.id }, [passwordSlot.id])

        // Backup + regular + biometric -> only backup
        slots = SlotList(slots: [passwordSlot, biometricSlot, backupSlot])
        XCTAssertEqual(slots.exportable().slots.map { $0.id }, [backupSlot.id])

        // 2 regular + biometric -> biometric stripped
        slots = SlotList(slots: [passwordSlot, passwordSlot2, biometricSlot])
        XCTAssertEqual(slots.exportable().slots.map { $0.id }, [passwordSlot.id, passwordSlot2.id])
    }
}
