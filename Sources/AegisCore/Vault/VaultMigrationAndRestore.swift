// SPDX-License-Identifier: GPL-3.0-only
//
// VaultMigrationAndRestore.swift
// AegisCore
//
// Full vault restore, format inspection, backup integrity checking, and iterative migration helpers.

import Foundation

/// Complete restore operation result describing everything restored from a backup.
public struct VaultRestoreSummary: Equatable {
    public let sourceName: String
    public let restoredEntries: Int
    public let restoredGroups: Int
    public let errorWarnings: [String]
    public let wasEncryptedBackup: Bool
    public let credentialsAdopted: Bool

    public init(
        sourceName: String,
        restoredEntries: Int,
        restoredGroups: Int,
        errorWarnings: [String],
        wasEncryptedBackup: Bool,
        credentialsAdopted: Bool
    ) {
        self.sourceName = sourceName
        self.restoredEntries = restoredEntries
        self.restoredGroups = restoredGroups
        self.errorWarnings = errorWarnings
        self.wasEncryptedBackup = wasEncryptedBackup
        self.credentialsAdopted = credentialsAdopted
    }
}

/// Coordinates restoring a vault from an Aegis backup file or third-party import,
/// optionally adopting the backup's encryption credentials so the Android vault password works on iOS.
public enum VaultRestoreService {
    /// Restores a vault from raw Aegis vault bytes (plaintext or encrypted).
    public static func restoreAegisVault(
        data: Data,
        password: String?,
        baseDirectory: URL,
        overrideExisting: Bool = true
    ) throws -> VaultRestoreSummary {
        let file = try VaultFile.fromBytes(data)
        if file.isEncrypted && overrideExisting {
            guard let password = password, !password.isEmpty else {
                throw VaultError.wrongPassword
            }
            guard let slots = file.header?.slots else {
                throw VaultError.fileError("Encrypted vault has no slots")
            }
            let pwSlots = slots.findAll(PasswordSlot.self)
            let masterKey = try VaultFileCredentials.decryptWithPassword(password: password, slots: pwSlots)
            let creds = VaultFileCredentials(key: masterKey, slots: slots)
            let obj = try file.getContent(creds: creds)
            let vault = try Vault.fromJson(obj)

            let repo = VaultRepository(baseDirectory: baseDirectory, vault: vault, creds: creds)
            try repo.save()
            return VaultRestoreSummary(
                sourceName: "Aegis Encrypted Vault",
                restoredEntries: vault.entries.count,
                restoredGroups: vault.groups.count,
                errorWarnings: [],
                wasEncryptedBackup: true,
                credentialsAdopted: true
            )
        }

        // Plaintext restore or merging into existing vault
        let obj = try file.getContent(creds: nil)
        let incomingVault = try Vault.fromJson(obj)

        if overrideExisting {
            let repo = VaultRepository(baseDirectory: baseDirectory, vault: incomingVault, creds: nil)
            try repo.save()
            return VaultRestoreSummary(
                sourceName: "Aegis Plaintext Vault",
                restoredEntries: incomingVault.entries.count,
                restoredGroups: incomingVault.groups.count,
                errorWarnings: [],
                wasEncryptedBackup: false,
                credentialsAdopted: false
            )
        }

        // Merge into existing repository
        let existingFile = try VaultRepository.readVaultFile(in: baseDirectory)
        let existingCreds: VaultFileCredentials?
        if existingFile.isEncrypted {
            guard let password = password, !password.isEmpty else {
                throw VaultError.wrongPassword
            }
            let pwSlots = existingFile.header?.slots?.findAll(PasswordSlot.self) ?? []
            let mk = try VaultFileCredentials.decryptWithPassword(password: password, slots: pwSlots)
            existingCreds = VaultFileCredentials(key: mk, slots: existingFile.header?.slots ?? SlotList())
        } else {
            existingCreds = nil
        }
        let repo = try VaultRepository.fromFile(in: baseDirectory, file: existingFile, creds: existingCreds)
        let report = try VaultMergeEngine.merge(incomingVault: incomingVault, into: repo, policy: .skipExactDuplicates)
        try repo.save()
        return VaultRestoreSummary(
            sourceName: "Aegis Vault Merge",
            restoredEntries: report.addedEntriesCount,
            restoredGroups: report.mergedGroupsCount,
            errorWarnings: report.conflicts.map { "Conflict for \($0.existingEntry.issuer) — \($0.existingEntry.name)" },
            wasEncryptedBackup: file.isEncrypted,
            credentialsAdopted: existingCreds != nil
        )
    }

    /// Restores from any Aegis importer format (Aegis JSON, andOTP, 2FAS, Google Auth, etc.).
    public static func restoreFromAnyImport(
        data: Data,
        fileName: String?,
        password: String?,
        baseDirectory: URL,
        replaceExisting: Bool = true
    ) throws -> VaultRestoreSummary {
        guard let (importer, initialState) = ImporterCatalog.autoDetect(data: data, fileName: fileName) else {
            throw DatabaseImporterError.invalidFormat("Unrecognized backup format")
        }
        let wasEncrypted = initialState.isEncrypted
        var state = initialState
        if wasEncrypted {
            guard let password = password, !password.isEmpty else {
                throw DatabaseImporterError.encryptedRequiresPassword
            }
            state = try state.decrypt(password: password)
        }

        // Special case: if encrypted Aegis vault and replacing existing vault on onboarding, adopt its credentials
        if replaceExisting, importer is AegisImporter, wasEncrypted,
           let pw = password, let file = try? VaultFile.fromBytes(data), file.isEncrypted,
           let slots = file.header?.slots {
            let pwSlots = slots.findAll(PasswordSlot.self)
            if let masterKey = try? VaultFileCredentials.decryptWithPassword(password: pw, slots: pwSlots) {
                let creds = VaultFileCredentials(key: masterKey, slots: slots)
                let repo = try VaultRepository.fromFile(in: baseDirectory, file: file, creds: creds)
                try repo.save()
                return VaultRestoreSummary(
                    sourceName: importer.name,
                    restoredEntries: repo.getEntries().count,
                    restoredGroups: repo.getGroups().count,
                    errorWarnings: [],
                    wasEncryptedBackup: true,
                    credentialsAdopted: true
                )
            }
        }

        let result = try state.convert()
        let entries = result.entries.values
        let groups = result.groups.values

        let existingFile: VaultFile?
        if !replaceExisting && VaultRepository.fileExists(in: baseDirectory) {
            existingFile = try? VaultRepository.readVaultFile(in: baseDirectory)
        } else {
            existingFile = nil
        }

        var creds: VaultFileCredentials? = nil
        if let ef = existingFile, ef.isEncrypted, let password = password, !password.isEmpty,
           let slots = ef.header?.slots {
            let mk = try VaultFileCredentials.decryptWithPassword(password: password, slots: slots.findAll(PasswordSlot.self))
            creds = VaultFileCredentials(key: mk, slots: slots)
        }

        let vault: Vault
        if let ef = existingFile {
            let content = try ef.getContent(creds: creds)
            vault = try Vault.fromJson(content)
        } else {
            vault = Vault()
        }

        let repo = VaultRepository(baseDirectory: baseDirectory, vault: vault, creds: creds)
        if replaceExisting {
            repo.wipeContents()
        }
        for g in groups where !repo.vault.groups.has(g) {
            try repo.addGroup(g)
        }
        for e in entries {
            repo.addEntry(e)
        }
        try repo.save()

        return VaultRestoreSummary(
            sourceName: importer.name,
            restoredEntries: entries.count,
            restoredGroups: groups.count,
            errorWarnings: result.errors.map { $0.localizedDescription },
            wasEncryptedBackup: wasEncrypted,
            credentialsAdopted: creds != nil
        )
    }
}

/// Inspects unsaved vault or backup metadata for display in UI lists.
public struct VaultMetadataSummary: Equatable {
    public let entryCount: Int
    public let groupCount: Int
    public let hasEncryption: Bool
    public let hasBiometricSlot: Bool
    public let hasBackupPasswordSlot: Bool
    public let iconsOptimized: Bool
    public let formatVersion: Int

    public static func inspect(repository: VaultRepository) -> VaultMetadataSummary {
        let creds = repository.getCredentials()
        return VaultMetadataSummary(
            entryCount: repository.getEntries().count,
            groupCount: repository.getGroups().count,
            hasEncryption: repository.isEncryptionEnabled,
            hasBiometricSlot: creds?.slots.has(BiometricSlot.self) == true,
            hasBackupPasswordSlot: repository.isBackupPasswordSet,
            iconsOptimized: repository.areIconsOptimized,
            formatVersion: Vault.version
        )
    }
}

/// Converts a vault into an explicit backup verification manifest (JSON) for archival integrity checks.
public struct VaultManifestBuilder {
    public static func buildManifestJSON(for repository: VaultRepository) throws -> Data {
        let entries = repository.getEntries()
        let groups = repository.getGroups()
        let stats = VaultStatisticsEngine.compute(entries: entries, groups: groups)
        let creds = repository.getCredentials()

        let dict: [String: Any] = [
            "format_version": Vault.version,
            "exported_at": Int64(Date().timeIntervalSince1970 * 1000),
            "total_entries": stats.totalEntries,
            "favorite_count": stats.favoriteCount,
            "total_groups": stats.totalGroups,
            "encrypted": repository.isEncryptionEnabled,
            "has_biometric_slot": creds?.slots.has(BiometricSlot.self) ?? false,
            "has_backup_slot": repository.isBackupPasswordSet,
            "by_type": stats.byType,
            "by_algorithm": stats.byAlgorithm,
            "entries": entries.map { $0.toJsonDict() }
        ]
        return try JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted, .sortedKeys])
    }

    /// Loads entries from a manifest JSON data blob created by `buildManifestJSON`.
    public static func loadEntries(from manifestData: Data) throws -> [VaultEntry] {
        guard let dict = try JSONSerialization.jsonObject(with: manifestData) as? [String: Any],
              let rawEntries = dict["entries"] as? [[String: Any]] else {
            throw VaultError.fileError("Invalid manifest JSON")
        }
        return try rawEntries.map { try VaultEntry.fromJson($0) }
    }
}
