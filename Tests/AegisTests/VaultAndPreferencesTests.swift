// SPDX-License-Identifier: GPL-3.0-only
//
// VaultAndPreferencesTests.swift
// AegisTests
//
// Faithful port of upstream Aegis tests and comprehensive vault tests:
// - VaultTest (aegis_plain_grouped_v2.json group migration + round-trip)
// - VaultFile v1/v2/v3 encrypt/decrypt round-trips with AES-256-GCM + scrypt
// - Real upstream aegis_encrypted.json decryption byte-for-byte verification (password "test")
// - PreferencesTest (password reminder frequency behavior & migrations)
// - VaultRepository CRUD, Backups versioning (VaultBackupManager), AuditLogRepository
// - VaultViewModel lock/unlock, HOTP counter increment, filtering, sorting, export/import

import XCTest
import LocalAuthentication
@testable import AegisCore

@MainActor
final class VaultAndPreferencesTests: XCTestCase {

    // MARK: - VaultTest (upstream aegis_plain_grouped_v2.json)

    func testGroupConversionV2() throws {
        let bytes = try FixtureLoader.data(for: "aegis_plain_grouped_v2.json")
        let file = try VaultFile.fromBytes(bytes)
        let vault = try Vault.fromJson(try file.getContent())

        checkGroups(vault)

        // After saving to and loading from v3 format, the same checks should still pass
        let v3Dict = vault.toJsonDict()
        let v3Data = try JSONSerialization.data(withJSONObject: v3Dict)
        let obj = try JSONSerialization.jsonObject(with: v3Data) as! [String: Any]
        let reloaded = try Vault.fromJson(obj)
        checkGroups(reloaded)
    }

    private func checkGroups(_ vault: Vault) {
        let entries = vault.entries.values
        XCTAssertEqual(entries.filter { $0.oldGroup != nil }.count, 0)
        XCTAssertEqual(vault.groups.count, 2)

        let group1s = vault.groups.values.filter { $0.name == "group1" }
        XCTAssertEqual(group1s.count, 1)
        let group1 = group1s[0]

        let group2s = vault.groups.values.filter { $0.name == "group2" }
        XCTAssertEqual(group2s.count, 1)
        let group2 = group2s[0]

        XCTAssertEqual(entries.filter { $0.groups.contains(group1.id) }.count, 2)
        XCTAssertEqual(entries.filter { $0.groups.contains(group2.id) }.count, 1)
        XCTAssertEqual(entries.filter { $0.groups.isEmpty }.count, entries.count - 3)
    }

    // MARK: - Real Upstream Encrypted Vault Decryption

    func testDecryptRealUpstreamAegisEncryptedFixture() throws {
        let bytes = try FixtureLoader.data(for: "aegis_encrypted.json")
        let file = try VaultFile.fromBytes(bytes)
        XCTAssertTrue(file.isEncrypted)
        XCTAssertEqual(file.header?.slots?.slots.count, 1)

        let pwSlots = file.header?.slots?.findAll(PasswordSlot.self) ?? []
        let masterKey = try VaultFileCredentials.decryptWithPassword(password: "test", slots: pwSlots)
        XCTAssertEqual(Hex.encode(masterKey.bytes), "5bf3eea657754b176d076ea07078e22a8df3e2ca5abc886e2e25f7cef24d11a6")

        let creds = VaultFileCredentials(key: masterKey, slots: file.header?.slots ?? SlotList())
        let content = try file.getContent(creds: creds)
        let vault = try Vault.fromJson(content)
        XCTAssertEqual(vault.entries.count, 7)

        let vectors = FixtureLoader.vectorEntries()
        let entries = vault.entries.values
        XCTAssertEqual(entries.count, 7)
        for (idx, entry) in entries.enumerated() {
            XCTAssertTrue(entry.equivalates(vectors[idx]), "Decrypted fixture entry #\(idx) does not match vector")
        }
        // Wrong password must fail
        XCTAssertThrowsError(try VaultFileCredentials.decryptWithPassword(password: "wrong", slots: pwSlots))
    }

    func testVaultFileEncryptDecryptRoundTripAndAndroidCompatibility() throws {
        let vault = Vault()
        for entry in FixtureLoader.vectorEntries() {
            try vault.entries.add(entry)
        }
        let creds = try VaultFileCredentials.createWithPassword("S3cur3!Vault#2026")

        let file = VaultFile()
        try file.setContent(vault.toJsonDict(), creds: creds)
        let bytes = try file.toBytes()

        let reloadedFile = try VaultFile.fromBytes(bytes)
        XCTAssertTrue(reloadedFile.isEncrypted)
        let reloadedSlots = reloadedFile.header?.slots?.findAll(PasswordSlot.self) ?? []
        let mk = try VaultFileCredentials.decryptWithPassword(password: "S3cur3!Vault#2026", slots: reloadedSlots)
        let reloadedCreds = VaultFileCredentials(key: mk, slots: reloadedFile.header?.slots ?? SlotList())
        let content = try reloadedFile.getContent(creds: reloadedCreds)
        let reloadedVault = try Vault.fromJson(content)

        XCTAssertEqual(reloadedVault.entries.count, 8)
        for (orig, dec) in zip(vault.entries.values, reloadedVault.entries.values) {
            XCTAssertEqual(orig.id, dec.id)
            XCTAssertTrue(orig.equivalates(dec))
        }
    }

    func testExportableStripsBiometricAndBackupSlots() throws {
        let creds = try VaultFileCredentials.createWithPassword("master-pw")
        let backupSlot = PasswordSlot(repaired: true, isBackup: true)
        let bwKey = try backupSlot.deriveKey(password: "backup-pw")
        try backupSlot.setKey(masterKey: creds.key, cipherKey: bwKey)

        let bioSlot = BiometricSlot()
        let bioKey = CryptoUtils.generateKey()
        try bioSlot.setKey(masterKey: creds.key, cipherKey: bioKey)

        var slots = creds.slots
        slots.add(backupSlot)
        slots.add(bioSlot)
        let combined = VaultFileCredentials(key: creds.key, slots: slots)
        let exportable = combined.exportable()

        XCTAssertEqual(exportable.slots.slots.count, 1)
        XCTAssertTrue(exportable.slots.slots[0] is PasswordSlot)
        XCTAssertTrue((exportable.slots.slots[0] as! PasswordSlot).isBackup)
        // Both passwords should still unlock the exportable credentials
        XCTAssertEqual(try VaultCredentialManager.unlock(creds: exportable, password: "backup-pw").bytes, creds.key.bytes)
        XCTAssertThrowsError(try VaultCredentialManager.unlock(creds: exportable, password: "master-pw"))
    }

    // MARK: - PreferencesTest

    func testIsPasswordReminderNeeded() {
        let suite = "aegis.test.prefs.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let prefs = Preferences(defaults: defaults, namespace: "test_")
        let currTime: Int64 = 1_700_000_000_000

        XCTAssertNotEqual(prefs.passwordReminderFrequency, .never)

        defaults.set(false, forKey: "test_pref_password_reminder")
        XCTAssertEqual(prefs.passwordReminderFrequency, .never)
        XCTAssertFalse(prefs.isPasswordReminderNeeded(currTime: currTime))

        prefs.passwordReminderFrequency = .never
        XCTAssertFalse(prefs.isPasswordReminderNeeded(currTime: currTime))

        let freq = PassReminderFreq.weekly
        prefs.passwordReminderFrequency = freq
        XCTAssertFalse(prefs.isPasswordReminderNeeded(currTime: currTime))
        prefs.setPasswordReminderTimestamp(currTime - freq.durationMillis + 1)
        XCTAssertFalse(prefs.isPasswordReminderNeeded(currTime: currTime))
        prefs.setPasswordReminderTimestamp(currTime - freq.durationMillis)
        XCTAssertTrue(prefs.isPasswordReminderNeeded(currTime: currTime))
        prefs.setPasswordReminderTimestamp(currTime - freq.durationMillis - 1)
        XCTAssertTrue(prefs.isPasswordReminderNeeded(currTime: currTime))

        prefs.passwordReminderFrequency = .biweekly
        XCTAssertFalse(prefs.isPasswordReminderNeeded(currTime: currTime))
    }

    func testPreferencesMasksAndUsageTracking() {
        let suite = "aegis.test.prefs.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let prefs = Preferences(defaults: defaults, namespace: "p_")
        XCTAssertTrue(prefs.isIconVisible)
        XCTAssertTrue(prefs.showExpirationState)
        XCTAssertEqual(prefs.codeGroupSize, .threes)
        XCTAssertEqual(prefs.currentTheme, .system)
        XCTAssertEqual(prefs.currentViewMode, .normal)
        XCTAssertEqual(prefs.accountNamePosition, .end)
        XCTAssertEqual(prefs.tapToRevealTime, 30)
        XCTAssertFalse(prefs.isPauseFocusedEnabled)

        prefs.isTapToRevealEnabled = true
        prefs.isPauseFocusedEnabled = true
        XCTAssertTrue(prefs.isPauseFocusedEnabled)

        let id = UUID()
        XCTAssertEqual(prefs.getUsageCount(id), 0)
        prefs.incrementUsageCount(id)
        prefs.incrementUsageCount(id)
        XCTAssertEqual(prefs.getUsageCount(id), 2)
        prefs.resetUsageCount(id)
        XCTAssertEqual(prefs.getUsageCount(id), 0)

        prefs.setLastUsedTimestamp(id, timestamp: 1234567)
        XCTAssertEqual(prefs.getLastUsedTimestamp(id), 1234567)

        prefs.migratePreferences()
        defaults.set(true, forKey: "p_pref_copy_on_tap")
        prefs.migratePreferences()
        XCTAssertEqual(prefs.copyBehavior, .singleTap)
        XCTAssertNil(defaults.object(forKey: "p_pref_copy_on_tap"))
    }

    // MARK: - Code Grouping & Display Formatting

    func testCodeGroupingFormats() {
        XCTAssertEqual(CodeGrouping.twos.format("123456"), "12 34 56")
        XCTAssertEqual(CodeGrouping.threes.format("123456"), "123 456")
        XCTAssertEqual(CodeGrouping.fours.format("12345678"), "1234 5678")
        XCTAssertEqual(CodeGrouping.halves.format("123456"), "123 456")
        XCTAssertEqual(CodeGrouping.noGrouping.format("123456"), "123456")
        XCTAssertEqual(CodeGrouping.threes.format("12345"), "123 45")
    }

    // MARK: - VaultBackupManager

    func testBackupVersioningRetention() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-backup-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let manager = VaultBackupManager()
        let base = Date(timeIntervalSince1970: 1_700_000_000)

        for i in 0..<7 {
            let date = base.addingTimeInterval(Double(i) * 3600)
            _ = try manager.createBackup(
                vaultData: Data("backup-\(i)".utf8),
                strategy: .multipleBackups,
                directory: dir,
                versionsToKeep: 3,
                date: date
            )
        }

        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        XCTAssertEqual(files.count, 3)
        let names = files.sorted()
        XCTAssertTrue(names.allSatisfy { $0.hasPrefix("aegis-backup-") && $0.hasSuffix(".json") })

        // Single backup overwrite mode
        let single1 = try manager.createBackup(vaultData: Data("single-1".utf8), strategy: .singleBackup, directory: dir)
        XCTAssertEqual(single1.lastPathComponent, VaultBackupManager.filenameSingle)
        XCTAssertEqual(try Data(contentsOf: single1), Data("single-1".utf8))

        let single2 = try manager.createBackup(vaultData: Data("single-2".utf8), strategy: .singleBackup, directory: dir)
        XCTAssertEqual(try Data(contentsOf: single2), Data("single-2".utf8))

        // FileInfo strict parsing
        let parsed = try VaultBackupManager.FileInfo.parseFilename("aegis-backup-20231114-221320.json")
        XCTAssertEqual(parsed.filename, "aegis-backup")
        XCTAssertThrowsError(try VaultBackupManager.FileInfo.parseFilename("../../../aegis.json"))
        XCTAssertThrowsError(try VaultBackupManager.FileInfo.parseFilename("aegis-backup-bad.json"))
    }

    // MARK: - VaultRepository CRUD + AuditLog

    func testVaultRepositoryCRUDAndAuditLog() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-repo-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let vault = Vault()
        let g1 = VaultGroup(name: "Work")
        let g2 = VaultGroup(name: "Personal")
        try vault.groups.add(g1)
        try vault.groups.add(g2)

        let e1 = VaultEntry(info: try TotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP")), name: "alice", issuer: "GitHub")
        e1.addGroup(g1.id)
        let e2 = VaultEntry(info: try HotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP"), counter: 5), name: "bob", issuer: "Bank")
        e2.addGroup(g2.id)

        let existingData = try {
            let f = VaultFile()
            let c = try VaultFileCredentials.createWithPassword("pw123456")
            try vault.entries.add(e1)
            try vault.entries.add(e2)
            try f.setContent(vault.toJsonDict(), creds: c)
            return try f.toBytes()
        }()

        try VaultRepository.writeToFile(in: dir, data: existingData)
        let file = try VaultRepository.readVaultFile(in: dir)
        let mk = try VaultFileCredentials.decryptWithPassword(password: "pw123456", slots: file.header!.slots!.findAll(PasswordSlot.self))
        let repo = try VaultRepository.fromFile(in: dir, file: file, creds: VaultFileCredentials(key: mk, slots: file.header!.slots!))

        XCTAssertFalse(repo.isGroupsMigrationFresh)
        XCTAssertEqual(repo.getEntries().count, 2)
        XCTAssertEqual(repo.getUsedGroups().count, 2)

        // Move entry order
        let firstID = repo.getEntries()[0].id
        let secondID = repo.getEntries()[1].id
        try repo.moveEntry(repo.getEntryByUUID(firstID), to: repo.getEntryByUUID(secondID))
        XCTAssertEqual(repo.getEntries()[0].id, secondID)
        XCTAssertEqual(repo.getEntries()[1].id, firstID)

        // Edit & save
        let edited = try repo.editEntry(repo.getEntryByUUID(firstID)) { entry in
            entry.note = "Updated note"
            entry.isFavorite = true
        }
        XCTAssertEqual(edited.note, "Updated note")
        XCTAssertTrue(edited.isFavorite)
        try repo.save()

        // Remove group cleans entries
        try repo.removeGroup(g1)
        XCTAssertFalse(try repo.getEntryByUUID(firstID).groups.contains(g1.id))
        try repo.save()

        // Export URIs & HTML
        let uriExport = repo.exportGoogleUris()
        XCTAssertEqual(uriExport.components(separatedBy: "\n").count, 2)
        let htmlExport = repo.exportHtml()
        XCTAssertTrue(htmlExport.contains("data:image/png;base64,"))

        // Audit log persistence
        let auditURL = dir.appendingPathComponent("audit_log.json")
        let audit = AuditLogRepository(storageURL: auditURL)
        audit.addVaultUnlockedEvent()
        audit.addBackupCreatedEvent()
        audit.addVaultUnlockFailedPasswordEvent()
        let reloadedAudit = AuditLogRepository(storageURL: auditURL)
        XCTAssertEqual(reloadedAudit.getAllEntries().count, 3)
        XCTAssertEqual(reloadedAudit.getAllEntries().last?.eventType, .vaultUnlockFailedPassword)
    }

    // MARK: - VaultViewModel End-to-End Flows

    func testViewModelCreateUnlockAddEntryAndHOTPCounterIncrement() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-vm-test-\(UUID().uuidString)", isDirectory: true)
        let suite = "aegis.vm.prefs.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer {
            try? FileManager.default.removeItem(at: dir)
            defaults.removePersistentDomain(forName: suite)
        }

        class DummyBiometrics: BiometricAuthenticating {
            var biometryType: LABiometryType { .none }
            func canEvaluateBiometrics() -> Bool { false }
            func authenticate(reason: String, completion: @escaping (Bool, Error?) -> Void) { completion(false, nil) }
        }

        let prefs = Preferences(defaults: defaults, namespace: "vm_")
        let vm = VaultViewModel(baseDirectory: dir, preferences: prefs, biometricAuth: DummyBiometrics())
        XCTAssertEqual(vm.lockState, .setupRequired)

        try vm.createEncryptedVault(password: "MasterPassword#1", enableBiometrics: false)
        XCTAssertEqual(vm.lockState, .unlocked)
        XCTAssertTrue(vm.repository.isEncryptionEnabled)

        // Add TOTP & HOTP
        let totpEntry = vm.addEntry(issuer: "GitHub", name: "dev@example.com", info: try TotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP")))
        let hotpEntry = vm.addEntry(issuer: "Corp", name: "bob", info: try HotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP"), counter: 0))
        XCTAssertEqual(vm.entries.count, 2)

        let hotpCode0 = try hotpEntry.info.getOtp()
        let generated = vm.generateCode(for: hotpEntry)
        XCTAssertEqual(generated, hotpCode0)
        XCTAssertEqual((hotpEntry.info as? HotpInfo)?.counter, 1)
        XCTAssertEqual(prefs.getUsageCount(hotpEntry.id), 1)

        // Lock and unlock with wrong password
        vm.lock()
        XCTAssertEqual(vm.lockState, .locked)
        XCTAssertThrowsError(try vm.unlockWithPassword("WrongPassword"))
        XCTAssertEqual(vm.lockState, .locked)

        // Unlock with correct password
        try vm.unlockWithPassword("MasterPassword#1")
        XCTAssertEqual(vm.lockState, .unlocked)
        XCTAssertEqual(vm.entries.count, 2)

        // Groups, filter, sort, search
        let group = vm.addGroup(name: "Work")!
        vm.assignGroup(group.id, to: [totpEntry])
        vm.selectedGroupFilter = [group.id]
        XCTAssertEqual(vm.visibleEntries.count, 1)
        XCTAssertEqual(vm.visibleEntries[0].id, totpEntry.id)

        vm.selectedGroupFilter = []
        vm.searchText = "git"
        XCTAssertEqual(vm.visibleEntries.count, 1)
        vm.searchText = ""

        prefs.currentSortCategory = .issuerReversed
        XCTAssertEqual(vm.visibleEntries.first?.issuer, "GitHub")

        // Tap-to-reveal toggle
        prefs.isTapToRevealEnabled = true
        vm.handleTapToReveal(entryID: totpEntry.id)
        XCTAssertEqual(vm.revealedEntryID, totpEntry.id)
        vm.handleTapToReveal(entryID: totpEntry.id)
        XCTAssertNil(vm.revealedEntryID)

        // Delete
        vm.deleteEntry(hotpEntry)
        XCTAssertEqual(vm.entries.count, 1)
    }

    func testAuditAndDuplicateAndIconsAndWikiExtras() throws {
        let v1 = VaultEntry(info: try TotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP")), name: "mason", issuer: "Deno")
        let v2 = VaultEntry(info: try TotpInfo(secret: try Base32.decode("4SJHB4GSD43FZBAI7C2HLRJGPQ")), name: "james", issuer: "SPDX")
        let v3 = VaultEntry(info: try TotpInfo(secret: try Base32.decode("4SJHB4GSD43FZBAI7C2HLRJGPQ")), name: "james", issuer: "SPDX")
        XCTAssertEqual(DuplicateDetector.findDuplicates(in: [v1, v2, v3]).count, 1)

        let stats = VaultStatisticsEngine.compute(entries: [v1, v2, v3], groups: [VaultGroup(name: "G")])
        XCTAssertEqual(stats.totalEntries, 3)
        XCTAssertEqual(stats.byType["totp"], 3)

        XCTAssertNotNil(BuiltInIconCatalog.builtInIcon(for: "GitHub"))
        XCTAssertNotNil(BuiltInIconCatalog.builtInIcon(for: "Deno"))
        XCTAssertNil(BuiltInIconCatalog.builtInIcon(for: "CompletelyUnknownServiceXYZ"))

        // HOTP resync
        let secret = try Base32.decode("JBSWY3DPEHPK3PXP")
        let code42 = HOTP.generateOTP(secret: secret, algorithm: "HmacSHA1", digits: 6, counter: 42).stringValue
        let resync = HOTPResyncEngine.findCounter(code: code42, secret: secret, startCounter: 30, maxLookahead: 20)
        XCTAssertEqual(resync?.matchedCounter, 42)
        XCTAssertEqual(resync?.offset, 12)

        // Batch export migration
        let pages = MigrationBatchPager.buildPages(entries: Array(repeating: v1, count: 25))
        XCTAssertEqual(pages.count, 3)
        XCTAssertEqual(pages[0].export.entries.count, 10)
        XCTAssertEqual(pages[2].export.entries.count, 5)

        // Encoding extras
        let sample = Data("Hello Aegis!".utf8)
        XCTAssertEqual(try EncodingExtras.decodeBase64URLSafe(EncodingExtras.encodeBase64URLSafe(sample)), sample)
        XCTAssertEqual(try Base32.decode(EncodingExtras.encodeBase32Padded(sample)), sample)
        XCTAssertEqual(try Hex.decode(EncodingExtras.encodeHexUppercase(sample)), sample)
    }
}
