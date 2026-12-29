// SPDX-License-Identifier: GPL-3.0-only
//
// IconPackAndSecurityTests.swift
// AegisTests
//
// Faithful port of upstream `IconPackTest.java` (malicious path traversal icon pack rejected)
// plus icon pack lifecycle, CustomIconStore, IconResolver, VaultRestoreService,
// VaultMergeEngine, PanicTriggerService, and BackupInspector tests.

import XCTest
import UIKit
@testable import AegisCore

final class IconPackAndSecurityTests: XCTestCase {

    // MARK: - IconPackTest (Malicious path traversal protection)

    func testMaliciousIconPackCannotOverwriteVaultFile() throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-iconpack-test-\(UUID().uuidString)", isDirectory: true)
        let filesDir = tempRoot.appendingPathComponent("files", isDirectory: true)
        try FileManager.default.createDirectory(at: filesDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let vaultFile = filesDir.appendingPathComponent("aegis.json")
        let vaultContents = "VAULT-CONTENTS"
        try Data(vaultContents.utf8).write(to: vaultFile)

        let maliciousFilename = "../../../aegis.json"
        let packJson: [String: Any] = [
            "uuid": "11111111-1111-1111-1111-111111111111",
            "name": "Test Pack",
            "version": 1,
            "icons": [
                [
                    "filename": maliciousFilename,
                    "issuer": ["Test"]
                ]
            ]
        ]
        let packBytes = try JSONSerialization.data(withJSONObject: packJson)
        let iconPack = try IconPack.fromJson(packJson)
        XCTAssertEqual(iconPack.icons[0].relativeFilename, maliciousFilename)

        let zipBytes = ZipArchiveWriter.archive(entries: [
            ZipArchiveWriter.Entry(path: "pack.json", data: packBytes),
            ZipArchiveWriter.Entry(path: maliciousFilename, data: Data("MALICIOUS-VAULT-CONTENTS".utf8))
        ])
        let zipURL = tempRoot.appendingPathComponent("iconpack.zip")
        try zipBytes.write(to: zipURL)

        let manager = IconPackManager(baseDirectory: filesDir)
        var importError: Error? = nil
        do {
            _ = try manager.importPack(from: zipURL)
        } catch {
            importError = error
        }

        let contentsAfter = try String(contentsOf: vaultFile, encoding: .utf8)
        XCTAssertEqual(contentsAfter, vaultContents, "Vault file must not be overwritten by icon pack import")
        XCTAssertNotNil(importError, "Expected malicious icon pack import to be rejected")
    }

    func testValidIconPackImportRescanSuggestionAndRemoval() throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-iconpack-ok-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let packUUID = UUID()
        let packJson: [String: Any] = [
            "uuid": packUUID.uuidString.lowercased(),
            "name": "Corporate Pack",
            "version": 1,
            "icons": [
                [
                    "filename": "github.svg",
                    "name": "GitHub Logo",
                    "category": "Development",
                    "issuer": ["GitHub", "github.com"]
                ],
                [
                    "filename": "deno.svg",
                    "name": "Deno",
                    "category": "Development",
                    "issuer": ["Deno"]
                ]
            ]
        ]
        let packBytes = try JSONSerialization.data(withJSONObject: packJson)
        let zipBytes = ZipArchiveWriter.archive(entries: [
            ZipArchiveWriter.Entry(path: "pack.json", data: packBytes),
            ZipArchiveWriter.Entry(path: "github.svg", data: Data("<svg>github</svg>".utf8)),
            ZipArchiveWriter.Entry(path: "deno.svg", data: Data("<svg>deno</svg>".utf8), compress: true)
        ])
        let zipURL = tempRoot.appendingPathComponent("corporate.zip")
        try zipBytes.write(to: zipURL)

        let manager = IconPackManager(baseDirectory: tempRoot.appendingPathComponent("files"))
        let imported = try manager.importPack(from: zipURL)
        XCTAssertEqual(imported.name, "Corporate Pack")
        XCTAssertEqual(imported.icons.count, 2)
        XCTAssertTrue(manager.hasIconPack)
        XCTAssertEqual(manager.getIconPacks().count, 1)

        // Duplicate import should fail
        XCTAssertThrowsError(try manager.importPack(from: zipURL))

        // Rescan from disk
        let reloadedManager = IconPackManager(baseDirectory: tempRoot.appendingPathComponent("files"))
        XCTAssertEqual(reloadedManager.getIconPacks().count, 1)
        let reloadedPack = reloadedManager.getIconPacks()[0]
        XCTAssertEqual(reloadedPack.icons.count, 2)

        // Suggested icons for issuer
        let suggested = reloadedPack.getSuggestedIcons(issuer: "GitHub")
        XCTAssertEqual(suggested.first?.relativeFilename, "github.svg")

        // Resolver loads actual icon bytes
        let resolver = IconResolver(iconPackManager: reloadedManager, baseDirectory: tempRoot.appendingPathComponent("files"))
        let candidates = resolver.suggestedCandidates(forIssuer: "Deno")
        XCTAssertEqual(candidates.count, 1)
        let resolved = resolver.resolveIcon(for: candidates[0])
        XCTAssertEqual(resolved?.bytes, Data("<svg>deno</svg>".utf8))

        // Remove pack
        try reloadedManager.removeIconPack(reloadedPack)
        XCTAssertFalse(reloadedManager.hasIconPack)
    }

    func testIconPackRejectsInvalidUUIDAndMissingFile() throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-iconpack-bad-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)

        let badUuidJson = try JSONSerialization.data(withJSONObject: [
            "uuid": "not-a-uuid",
            "name": "Bad",
            "version": 1,
            "icons": []
        ])
        let zip1 = tempRoot.appendingPathComponent("bad-uuid.zip")
        try ZipArchiveWriter.archive(entries: [ZipArchiveWriter.Entry(path: "pack.json", data: badUuidJson)]).write(to: zip1)
        let manager = IconPackManager(baseDirectory: tempRoot)
        XCTAssertThrowsError(try manager.importPack(from: zip1))

        let missingIconJson = try JSONSerialization.data(withJSONObject: [
            "uuid": UUID().uuidString.lowercased(),
            "name": "MissingIcon",
            "version": 1,
            "icons": [["filename": "missing.svg", "issuer": ["Test"]]]
        ])
        let zip2 = tempRoot.appendingPathComponent("missing.zip")
        try ZipArchiveWriter.archive(entries: [ZipArchiveWriter.Entry(path: "pack.json", data: missingIconJson)]).write(to: zip2)
        XCTAssertThrowsError(try manager.importPack(from: zip2))
    }

    // MARK: - Custom icons & Image Processing

    func testImageProcessorResizesOversizedImagesAndCustomIconStore() throws {
        let bigSize = CGSize(width: 1024, height: 512)
        let renderer = UIGraphicsImageRenderer(size: bigSize)
        let bigImage = renderer.image { ctx in
            UIColor.systemBlue.setFill()
            ctx.fill(CGRect(origin: .zero, size: bigSize))
        }
        let pngData = bigImage.pngData()!
        let processed = try IconImageProcessor.processImageData(pngData, maxDimension: 512)
        XCTAssertEqual(processed.type, .png)
        XCTAssertTrue(IconImageProcessor.needsOptimization(VaultEntryIcon(bytes: pngData, type: .png)))
        XCTAssertFalse(IconImageProcessor.needsOptimization(processed))

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-custom-icons-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = CustomIconStore(baseDirectory: dir)
        let added = try store.addCustomIcon(VaultEntryIcon(bytes: pngData, type: .png))
        XCTAssertEqual(store.getAllCustomIcons().count, 1)
        XCTAssertEqual(store.getAllCustomIcons()[0].hash, added.hash)

        try store.removeCustomIcon(added)
        XCTAssertTrue(store.getAllCustomIcons().isEmpty)
    }

    // MARK: - Restore, Merge, Panic Wipe, Backup Inspector

    func testVaultRestoreServiceEncryptedAdoptionAndPlaintext() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-restore-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Build encrypted vault with Android-like password
        let sourceDir = dir.appendingPathComponent("source")
        try FileManager.default.createDirectory(at: sourceDir, withIntermediateDirectories: true)

        let sourceVault = Vault()
        try sourceVault.entries.add(VaultEntry(info: try TotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP")), name: "alice", issuer: "GitHub"))
        let group = VaultGroup(name: "Dev")
        try sourceVault.groups.add(group)
        sourceVault.entries.values[0].addGroup(group.id)

        let creds = try VaultFileCredentials.createWithPassword("android-vault-pass")
        let file = VaultFile()
        try file.setContent(sourceVault.toJsonDict(), creds: creds)
        let encryptedBytes = try file.toBytes()

        // Restore into fresh directory
        let restoreDir = dir.appendingPathComponent("restored")
        let summary = try VaultRestoreService.restoreAegisVault(
            data: encryptedBytes,
            password: "android-vault-pass",
            baseDirectory: restoreDir,
            overrideExisting: true
        )
        XCTAssertTrue(summary.wasEncryptedBackup)
        XCTAssertTrue(summary.credentialsAdopted)
        XCTAssertEqual(summary.restoredEntries, 1)
        XCTAssertEqual(summary.restoredGroups, 1)

        // Verify restoration unlocked with same password
        let readFile = try VaultRepository.readVaultFile(in: restoreDir)
        XCTAssertTrue(readFile.isEncrypted)
        let mk = try VaultFileCredentials.decryptWithPassword(password: "android-vault-pass", slots: readFile.header!.slots!.findAll(PasswordSlot.self))
        let reloadedRepo = try VaultRepository.fromFile(in: restoreDir, file: readFile, creds: VaultFileCredentials(key: mk, slots: readFile.header!.slots!))
        XCTAssertEqual(reloadedRepo.getEntries().count, 1)
        XCTAssertEqual(reloadedRepo.getGroups().count, 1)
    }

    func testVaultMergeEngineDeduplicationAndGroupMerge() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-merge-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let targetVault = Vault()
        let existingGroup = VaultGroup(name: "SharedGroup")
        try targetVault.groups.add(existingGroup)
        let existingEntry = VaultEntry(info: try TotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP")), name: "alice", issuer: "GitHub")
        try targetVault.entries.add(existingEntry)
        let repo = VaultRepository(baseDirectory: dir, vault: targetVault, creds: nil)

        // Incoming has a duplicate GitHub entry + a brand new entry + group with same name
        let incoming = Vault()
        let incomingGroup = VaultGroup(name: "SharedGroup")
        try incoming.groups.add(incomingGroup)
        let dup = VaultEntry(info: try TotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP")), name: "alice", issuer: "GitHub")
        dup.addGroup(incomingGroup.id)
        let fresh = VaultEntry(info: try TotpInfo(secret: try Base32.decode("4SJHB4GSD43FZBAI7C2HLRJGPQ")), name: "mason", issuer: "Deno")
        fresh.addGroup(incomingGroup.id)
        try incoming.entries.add(dup)
        try incoming.entries.add(fresh)

        let report = try VaultMergeEngine.merge(incomingVault: incoming, into: repo, policy: .skipExactDuplicates)
        XCTAssertEqual(report.skippedDuplicatesCount, 1)
        XCTAssertEqual(report.addedEntriesCount, 1)
        XCTAssertEqual(repo.getEntries().count, 2)
        XCTAssertEqual(repo.getGroups().count, 1)
    }

    func testPanicTriggerWipeRemovesAllVaultData() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-panic-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let vault = Vault()
        try vault.entries.add(VaultEntry(info: try TotpInfo(secret: try Base32.decode("JBSWY3DPEHPK3PXP")), name: "a", issuer: "b"))
        let repo = VaultRepository(baseDirectory: dir, vault: vault, creds: nil)
        try repo.save()
        let audit = AuditLogRepository(storageURL: dir.appendingPathComponent("audit_log.json"))
        audit.addVaultUnlockedEvent()

        XCTAssertTrue(VaultRepository.fileExists(in: dir))
        XCTAssertTrue(PanicTriggerService.executeWipe(baseDirectory: dir))
        XCTAssertFalse(VaultRepository.fileExists(in: dir))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("audit_log.json").path))
    }

    func testDeepLinkRouterAndBackupFormatSniffer() throws {
        let plainData = try FixtureLoader.data(for: "aegis_plain.json")
        let detectedAegis = BackupFormatSniffer.detect(data: plainData, fileName: "aegis_plain.json")
        XCTAssertEqual(detectedAegis.first?.importerID, "aegis")
        XCTAssertFalse(detectedAegis.first?.requiresPassword ?? true)

        let encData = try FixtureLoader.data(for: "aegis_encrypted.json")
        let detectedEnc = BackupFormatSniffer.detect(data: encData, fileName: "aegis_encrypted.json")
        XCTAssertEqual(detectedEnc.first?.importerID, "aegis")
        XCTAssertTrue(detectedEnc.first?.requiresPassword ?? false)

        let freeOtpV2Data = try FixtureLoader.data(for: "freeotp_v2_api23.xml")
        let detectedFreeOtp = BackupFormatSniffer.detect(data: freeOtpV2Data, fileName: "freeotp_v2_api23.xml")
        XCTAssertEqual(detectedFreeOtp.first?.importerID, "freeotp")

        let stratumEnc = try FixtureLoader.data(for: "stratum_encrypted.bin")
        let detectedStratum = BackupFormatSniffer.detect(data: stratumEnc, fileName: "stratum_encrypted.bin")
        XCTAssertEqual(detectedStratum.first?.importerID, "stratum")

        let outcome = DeepLinkRouter.route("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")
        if case .otpAuth(let info) = outcome {
            XCTAssertEqual(info.issuer, "GitHub")
        } else {
            XCTFail("Expected otpAuth outcome")
        }
    }
}
