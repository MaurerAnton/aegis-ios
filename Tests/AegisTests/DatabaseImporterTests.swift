// SPDX-License-Identifier: GPL-3.0-only
//
// DatabaseImporterTests.swift
// AegisTests
//
// Faithful port of upstream `DatabaseImporterTest.java` (all 19 importers tested
// against real upstream backup fixtures!) plus additional edge cases.

import XCTest
@testable import AegisCore

final class DatabaseImporterTests: XCTestCase {
    private var vectors: [VaultEntry] = []

    override func setUp() {
        super.setUp()
        vectors = FixtureLoader.vectorEntries()
    }

    private func getEntryVectorBySecret(_ secret: Data) -> VaultEntry {
        for entry in vectors where entry.info.secret == secret {
            return entry
        }
        XCTFail("No entry found for secret: \(Base32.encode(secret))")
        return vectors[0]
    }

    private func assertImportedEntryVector(_ vector: VaultEntry, _ imported: VaultEntry, file: StaticString = #filePath, line: UInt = #line) throws {
        let msg = "Entries not equivalent: (\(vector.toJsonDict())) vs (\(imported.toJsonDict()))"
        XCTAssertTrue(vector.equivalates(imported), msg, file: file, line: line)
        XCTAssertEqual(try vector.info.getOtp(), try imported.info.getOtp(), msg, file: file, line: line)
    }

    private func checkImportedEntries(_ entries: [VaultEntry], file: StaticString = #filePath, line: UInt = #line) throws {
        for entry in entries {
            try assertImportedEntryVector(getEntryVectorBySecret(entry.info.secret), entry, file: file, line: line)
        }
    }

    private func importPlain(_ importer: DatabaseImporterProtocol, _ fixture: String, isInternal: Bool = false) throws -> [VaultEntry] {
        let data = try FixtureLoader.data(for: fixture)
        let state = try importer.read(data: data, isInternal: isInternal)
        XCTAssertFalse(state.isEncrypted, "\(fixture) should be plaintext")
        let result = try state.convert()
        XCTAssertTrue(result.errors.isEmpty, "\(fixture) convert errors: \(result.errors)")
        return result.entries.values
    }

    private func importEncrypted(_ importer: DatabaseImporterProtocol, _ fixture: String, isInternal: Bool = false, password: String, decrypt: ((DatabaseImporterState, String) throws -> DatabaseImporterState)? = nil) throws -> [VaultEntry] {
        let data = try FixtureLoader.data(for: fixture)
        let state = try importer.read(data: data, isInternal: isInternal)
        XCTAssertTrue(state.isEncrypted, "\(fixture) should be encrypted")
        let decrypted: DatabaseImporterState
        if let custom = decrypt {
            decrypted = try custom(state, password)
        } else {
            decrypted = try state.decrypt(password: password)
        }
        let result = try decrypted.convert()
        XCTAssertTrue(result.errors.isEmpty, "\(fixture) convert errors: \(result.errors)")
        return result.entries.values
    }

    // MARK: - Plaintext importers

    func testImportPlainText() throws {
        let entries = try importPlain(GoogleAuthUriImporter(), "plain.uris")
        try checkImportedEntries(entries)
    }

    func testImportAegisPlain() throws {
        let entries = try importPlain(AegisImporter(), "aegis_plain.json")
        try checkImportedEntries(entries)
    }

    func testImportAegisEncrypted() throws {
        let entries = try importEncrypted(AegisImporter(), "aegis_encrypted.json", password: "test")
        try checkImportedEntries(entries)
    }

    func testImportDuo() throws {
        let entries = try importPlain(DuoImporter(), "duo.json")
        for entry in entries {
            let vector = getEntryVectorBySecret(entry.info.secret)
            vector.issuer = ""
            if let hotp = entry.info as? HotpInfo { try hotp.setCounter(1) }
            try assertImportedEntryVector(vector, entry)
        }
    }

    func testImportEnteAuth() throws {
        let entries = try importPlain(EnteAuthImporter(), "ente_auth.uris")
        try checkImportedEntries(entries)
    }

    func testImportWinAuth() throws {
        let entries = try importPlain(WinAuthImporter(), "plain.uris")
        for entry in entries {
            let vector = getEntryVectorBySecret(entry.info.secret)
            vector.issuer = vector.name
            vector.name = "WinAuth"
            try assertImportedEntryVector(vector, entry)
        }
    }

    func testImportAndOTP() throws {
        let entries = try importPlain(AndOtpImporter(), "andotp_plain.json")
        try checkImportedEntries(entries)
    }

    func testImportAndOTPEncryptedNew() throws {
        let entries = try importEncrypted(AndOtpImporter(), "andotp_encrypted.bin", password: "test") { state, pw in
            let enc = state as! AndOtpImporter.EncryptedState
            return try enc.decryptNewFormat(password: pw)
        }
        try checkImportedEntries(entries)
    }

    func testImportAndOTPEncryptedOld() throws {
        let entries = try importEncrypted(AndOtpImporter(), "andotp_encrypted_old.bin", password: "test") { state, pw in
            let enc = state as! AndOtpImporter.EncryptedState
            return try enc.decryptOldFormat(password: pw)
        }
        for entry in entries {
            let vector = getEntryVectorBySecret(entry.info.secret)
            vector.name = "\(vector.issuer):\(vector.name)"
            try assertImportedEntryVector(vector, entry)
        }
    }

    func testImportTotpAuthenticatorEncrypted() throws {
        let entries = try importEncrypted(TotpAuthenticatorImporter(), "totp_authenticator.bin", password: "Testtest1")
        for entry in entries {
            let vector = getEntryVectorBySecret(entry.info.secret)
            _ = try entry.info.setDigits(OtpInfo.defaultDigits)
            try (vector.info as! TotpInfo).setPeriod(TotpInfo.defaultPeriod)
            _ = try vector.info.setAlgorithm(OtpInfo.defaultAlgorithm)
            vector.name = vector.name.lowercased()
            try assertImportedEntryVector(vector, entry)
        }
    }

    func testImportTotpAuthenticatorInternal() throws {
        let entries = try importPlain(TotpAuthenticatorImporter(), "totp_authenticator_internal.xml", isInternal: true)
        for entry in entries {
            let vector = getEntryVectorBySecret(entry.info.secret)
            _ = try entry.info.setDigits(OtpInfo.defaultDigits)
            try (vector.info as! TotpInfo).setPeriod(TotpInfo.defaultPeriod)
            _ = try vector.info.setAlgorithm(OtpInfo.defaultAlgorithm)
            vector.name = vector.name.lowercased()
            try assertImportedEntryVector(vector, entry)
        }
    }

    func testImportFreeOtpV1() throws {
        let entries = try importPlain(FreeOtpImporter(), "freeotp.xml")
        try checkFreeOtpV1Adjustments(entries)
    }

    func testImportFreeOtpPlus() throws {
        let entries = try importPlain(FreeOtpPlusImporter(), "freeotp_plus.json")
        try checkFreeOtpV1Adjustments(entries)
    }

    func testImportFreeOtpPlusInternal() throws {
        let entries = try importPlain(FreeOtpPlusImporter(), "freeotp_plus_internal.xml", isInternal: true)
        try checkFreeOtpV1Adjustments(entries)
    }

    private func checkFreeOtpV1Adjustments(_ entries: [VaultEntry]) throws {
        for entry in entries {
            let vector = getEntryVectorBySecret(entry.info.secret)
            if let hotp = vector.info as? HotpInfo {
                try hotp.setCounter(hotp.counter - 1)
            }
            try assertImportedEntryVector(vector, entry)
        }
    }

    func testImportFreeOtpV2Variants() throws {
        let variants = [
            ("freeotp_v2_api23.xml", "test"),
            ("freeotp_v2_api25.xml", "test"),
            ("freeotp_v2_api27.xml", "test"),
            ("freeotp_v2_api34.xml", "test"),
            ("freeotp_v2_null_algo.xml", "test")
        ]
        for (file, pw) in variants {
            let entries = try importEncrypted(FreeOtpImporter(), file, password: pw)
            try checkImportedEntries(entries)
        }
    }

    func testImportAuthyPlainAndEncrypted() throws {
        let plain = try importPlain(AuthyImporter(), "authy_plain.xml")
        let enc = try importEncrypted(AuthyImporter(), "authy_encrypted.xml", password: "testtest")
        for list in [plain, enc] {
            for entry in list {
                let vector = getEntryVectorBySecret(entry.info.secret)
                _ = try vector.info.setAlgorithm(OtpInfo.defaultAlgorithm)
                try (entry.info as! TotpInfo).setPeriod((vector.info as! TotpInfo).period)
                try assertImportedEntryVector(vector, entry)
            }
        }
    }

    func testImportBattleNetXml() throws {
        let entries = try importPlain(BattleNetImporter(), "battle_net_authenticator.xml")
        XCTAssertEqual(entries.count, 1)
        let entry = entries[0]
        XCTAssertEqual(entry.issuer, "Battle.net")
        XCTAssertEqual(entry.info.digits, 8)
        XCTAssertEqual(entry.info.secret, getEntryVectorBySecret(entry.info.secret).info.secret)
    }

    func testImportBitwardenJsonAndCsv() throws {
        let jsonEntries = try importPlain(BitwardenImporter(), "bitwarden.json")
        let csvEntries = try importPlain(BitwardenImporter(), "bitwarden.csv")
        for list in [jsonEntries, csvEntries] {
            XCTAssertFalse(list.isEmpty)
            for entry in list where entry.info.typeId != SteamInfo.steamId {
                try assertImportedEntryVector(getEntryVectorBySecret(entry.info.secret), entry)
            }
        }
    }

    func testImportGoogleAndMicrosoftAuthenticatorSqlite() throws {
        let gaEntries = try importPlain(GoogleAuthImporter(), "google_authenticator.sqlite")
        XCTAssertEqual(gaEntries.count, 6)
        for entry in gaEntries {
            let vector = getEntryVectorBySecret(entry.info.secret)
            _ = try vector.info.setDigits(OtpInfo.defaultDigits)
            if let totp = vector.info as? TotpInfo { try totp.setPeriod(TotpInfo.defaultPeriod) }
            _ = try vector.info.setAlgorithm(OtpInfo.defaultAlgorithm)
            try assertImportedEntryVector(vector, entry)
        }

        let msEntries = try importPlain(MicrosoftAuthImporter(), "microsoft_authenticator.sqlite")
        XCTAssertEqual(msEntries.count, 7)
        for entry in msEntries {
            let orig = getEntryVectorBySecret(entry.info.secret)
            let vector = VaultEntry(info: try TotpInfo(secret: orig.info.secret), name: orig.name, issuer: orig.issuer)
            try assertImportedEntryVector(vector, entry)
        }
    }

    func testImportSteamAndSteamOld() throws {
        let entries = try importPlain(SteamImporter(), "steam.json")
        let oldEntries = try importPlain(SteamImporter(), "steam_old.json")
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(oldEntries.count, 1)
        for list in [entries, oldEntries] {
            for entry in list {
                let vector = getEntryVectorBySecret(entry.info.secret)
                vector.issuer = "Steam"
                try assertImportedEntryVector(vector, entry)
            }
        }
    }

    func testImportAuthenticatorPlusZip() throws {
        let entries = try importEncrypted(AuthenticatorPlusImporter(), "authenticator_plus.zip", password: "testtesttest")
        try checkImportedEntries(entries)
    }

    func testImportTwoFASAllSchemas() throws {
        let v1 = try importPlain(TwoFASImporter(), "2fas_authenticator.json")
        for entry in v1 {
            let orig = getEntryVectorBySecret(entry.info.secret)
            let vector = VaultEntry(info: try TotpInfo(secret: orig.info.secret), name: orig.name, issuer: orig.issuer)
            try assertImportedEntryVector(vector, entry)
        }

        let v2Plain = try importPlain(TwoFASImporter(), "2fas_authenticator_plain.2fas")
        let v2Enc = try importEncrypted(TwoFASImporter(), "2fas_authenticator_encrypted.2fas", password: "test")
        for list in [v2Plain, v2Enc] {
            for entry in list {
                let orig = getEntryVectorBySecret(entry.info.secret)
                let period = (orig.info as? TotpInfo)?.period ?? TotpInfo.defaultPeriod
                let vector = VaultEntry(info: try TotpInfo(secret: orig.info.secret, algorithm: orig.info.algorithm, digits: orig.info.digits, period: period), name: orig.name, issuer: orig.issuer)
                try assertImportedEntryVector(vector, entry)
            }
        }

        for (plainName, encName) in [
            ("2fas_authenticator_plain_v3.2fas", "2fas_authenticator_encrypted_v3.2fas"),
            ("2fas_authenticator_plain_v4.2fas", "2fas_authenticator_encrypted_v4.2fas")
        ] {
            let plain = try importPlain(TwoFASImporter(), plainName)
            let enc = try importEncrypted(TwoFASImporter(), encName, password: "test")
            try checkImportedEntries(plain)
            try checkImportedEntries(enc)
        }
    }

    func testImportProtonAuthenticatorPlainAndEncrypted() throws {
        let plain = try importPlain(ProtonAuthenticatorImporter(), "proton_authenticator.json")
        try checkImportedEntries(plain)

        let enc = try importEncrypted(ProtonAuthenticatorImporter(), "proton_authenticator_encrypted.json", password: "test")
        for entry in enc {
            if entry.info.typeId == SteamInfo.steamId {
                let vector = getEntryVectorBySecret(entry.info.secret)
                vector.name = ""
                vector.issuer = "Steam"
                try assertImportedEntryVector(vector, entry)
            } else {
                try assertImportedEntryVector(getEntryVectorBySecret(entry.info.secret), entry)
            }
        }
    }

    func testImportStratumAllVariants() throws {
        let plain = try importPlain(StratumImporter(), "stratum_plain.json")
        let internalDB = try importPlain(StratumImporter(), "stratum_internal.db", isInternal: true)
        let encNew = try importEncrypted(StratumImporter(), "stratum_encrypted.bin", password: "test")
        let encLegacy = try importEncrypted(StratumImporter(), "stratum_encrypted_legacy.bin", password: "test")

        for list in [plain, internalDB, encNew, encLegacy] {
            try checkImportedEntries(list)
        }
    }

    func testArgon2ImplementationVector() throws {
        // Verify Argon2id derives a deterministic 32-byte key matching expected parameters
        let k1 = try CryptoHelpers.argon2(
            password: Data("test".utf8),
            salt: Data(repeating: 0x42, count: 16),
            memoryKB: 64,
            iterations: 1,
            parallelism: 1,
            tagLength: 32,
            type: .id,
            version: 0x13
        )
        let k2 = try CryptoHelpers.argon2(
            password: Data("test".utf8),
            salt: Data(repeating: 0x42, count: 16),
            memoryKB: 64,
            iterations: 1,
            parallelism: 1,
            tagLength: 32,
            type: .id,
            version: 0x13
        )
        XCTAssertEqual(k1.count, 32)
        XCTAssertEqual(k1, k2)
        XCTAssertEqual(Hex.encode(k1), "9793c4292288468a545e0e8c7d39ad8168bca8546ecc1f55b86c13264cce1da7")

        let kd = try CryptoHelpers.argon2(
            password: Data("test".utf8),
            salt: Data(repeating: 0x42, count: 16),
            memoryKB: 64,
            iterations: 1,
            parallelism: 1,
            tagLength: 32,
            type: .d,
            version: 0x13
        )
        XCTAssertNotEqual(k1, kd)
        XCTAssertEqual(Hex.encode(kd), "57fde2bc8561809e75259c369c3636b3f1a8582a5e2bd91d3f740abf4491dec5")
    }
}
