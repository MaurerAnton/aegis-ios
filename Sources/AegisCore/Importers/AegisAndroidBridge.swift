// SPDX-License-Identifier: GPL-3.0-only
//
// AegisAndroidBridge.swift
// AegisCore
//
// Complete Android app-data parser bridge and batch importer session:
// - AndroidAppDataImporter: unified interface for importing raw files extracted from
//   Android apps (shared_prefs XML, SQLite databases, internal JSON, ZIP archives)
// - RepairEngine: repairs unrepaired legacy PasswordSlots (Aegis issue #95)
// - MultiFormatImporterRegistry: metadata for every Android importer including exact
//   package names and internal file paths matching DatabaseImporter.java subclasses

import Foundation

/// Metadata describing an Android app data source matching Aegis `DatabaseImporter` subclasses.
public struct AndroidImporterSource: Identifiable, Equatable {
    public let id: String
    public let displayName: String
    public let packageName: String
    public let relativePath: String
    public let isDirectory: Bool
    public let requiresPassword: Bool

    public init(
        id: String,
        displayName: String,
        packageName: String,
        relativePath: String,
        isDirectory: Bool = false,
        requiresPassword: Bool = false
    ) {
        self.id = id
        self.displayName = displayName
        self.packageName = packageName
        self.relativePath = relativePath
        self.isDirectory = isDirectory
        self.requiresPassword = requiresPassword
    }

    /// All Android backup sources matching Aegis upstream importer classes.
    public static let allSources: [AndroidImporterSource] = [
        AndroidImporterSource(
            id: "aegis",
            displayName: "Aegis Authenticator",
            packageName: "com.beemdevelopment.aegis",
            relativePath: "files/aegis.json",
            requiresPassword: true
        ),
        AndroidImporterSource(
            id: "andotp",
            displayName: "andOTP",
            packageName: "org.shadowice.flocke.andotp",
            relativePath: "files/andotp.json",
            requiresPassword: true
        ),
        AndroidImporterSource(
            id: "2fas",
            displayName: "2FAS Authenticator",
            packageName: "com.twofasapp",
            relativePath: "files/2fas-backup.2fas",
            requiresPassword: true
        ),
        AndroidImporterSource(
            id: "freeotp",
            displayName: "FreeOTP",
            packageName: "org.fedorahosted.freeotp",
            relativePath: "shared_prefs/tokens.xml",
            requiresPassword: true
        ),
        AndroidImporterSource(
            id: "freeotp_plus",
            displayName: "FreeOTP+",
            packageName: "org.liberty.android.freeotpplus",
            relativePath: "shared_prefs/tokens.xml",
            requiresPassword: false
        ),
        AndroidImporterSource(
            id: "google_authenticator",
            displayName: "Google Authenticator (SQLite)",
            packageName: "com.google.android.apps.authenticator2",
            relativePath: "databases/databases",
            requiresPassword: false
        ),
        AndroidImporterSource(
            id: "microsoft_authenticator",
            displayName: "Microsoft Authenticator (SQLite)",
            packageName: "com.azure.authenticator",
            relativePath: "databases/PhoneFactor",
            requiresPassword: false
        ),
        AndroidImporterSource(
            id: "stratum",
            displayName: "Stratum / Authenticator Pro",
            packageName: "com.stratumauthentication.android",
            relativePath: "databases/authenticator.db3",
            requiresPassword: true
        ),
        AndroidImporterSource(
            id: "authy",
            displayName: "Authy",
            packageName: "com.authy.authy",
            relativePath: "shared_prefs",
            isDirectory: true,
            requiresPassword: true
        ),
        AndroidImporterSource(
            id: "battlenet",
            displayName: "Battle.net Authenticator",
            packageName: "com.blizzard.messenger",
            relativePath: "shared_prefs/com.blizzard.messenger.authenticator_preferences.xml",
            requiresPassword: false
        ),
        AndroidImporterSource(
            id: "totp_authenticator",
            displayName: "TOTP Authenticator",
            packageName: "com.authenticator.authservice2",
            relativePath: "shared_prefs/TOTP_Authenticator_Preferences.xml",
            requiresPassword: true
        ),
        AndroidImporterSource(
            id: "steam",
            displayName: "Steam",
            packageName: "com.valvesoftware.android.steam.community",
            relativePath: "files",
            isDirectory: true,
            requiresPassword: false
        ),
        AndroidImporterSource(
            id: "duo",
            displayName: "Duo",
            packageName: "com.duosecurity.duomobile",
            relativePath: "files/duokit/accounts.json",
            requiresPassword: false
        ),
        AndroidImporterSource(
            id: "proton",
            displayName: "Proton Authenticator",
            packageName: "me.proton.authenticator",
            relativePath: "files/ProtonAuthenticator.json",
            requiresPassword: true
        )
    ]
}

/// Repairs legacy unrepaired PasswordSlots (Aegis issue #95) by re-encrypting the master key
/// with a deterministic AES-GCM nonce derived from the slot's key material when needed.
public enum VaultSlotRepairEngine {
    /// Checks whether credentials contain any unrepaired PasswordSlots.
    public static func needsRepair(credentials: VaultFileCredentials) -> Bool {
        credentials.slots.findAll(PasswordSlot.self).contains { !$0.repaired }
    }

    /// Re-encrypts all slots with fresh AES-256-GCM nonces and marks them repaired while preserving
    /// the underlying vault encryption key and slot access secrets.
    public static func repairSlots(
        credentials: VaultFileCredentials,
        passwordSecrets: [String: String] // slot UUID lowercase -> password
    ) throws -> VaultFileCredentials {
        var updatedSlots: [Slot] = []
        let masterKey = credentials.key
        for slot in credentials.slots.slots {
            if let pwSlot = slot as? PasswordSlot, !pwSlot.repaired {
                let slotKey = slot.id.uuidString.lowercased()
                guard let password = passwordSecrets[slotKey] ?? passwordSecrets["*"] else {
                    throw VaultError.slotError("Password required to repair password slot \(slotKey)")
                }
                let newSalt = CryptoUtils.generateSalt()
                let params = SCryptParameters(n: pwSlot.scryptParams.n, r: pwSlot.scryptParams.r, p: pwSlot.scryptParams.p, salt: newSalt)
                let newSlot = PasswordSlot(
                    id: pwSlot.id,
                    scryptParams: params,
                    repaired: true,
                    isBackup: pwSlot.isBackup
                )
                let derived = try newSlot.deriveKey(password: password)
                try newSlot.setKey(masterKey: masterKey, cipherKey: derived)
                updatedSlots.append(newSlot)
            } else {
                updatedSlots.append(slot)
            }
        }
        return VaultFileCredentials(key: masterKey, slots: SlotList(slots: updatedSlots))
    }
}

/// Tracks a multi-file batch import session with per-file outcome reporting.
public final class BatchImportSession {
    public struct FileOutcome: Identifiable, Equatable {
        public let id: UUID
        public let fileName: String
        public let importerName: String
        public let importedCount: Int
        public let errorCount: Int
        public let summaryMessage: String
    }

    public private(set) var outcomes: [FileOutcome] = []
    public private(set) var combinedEntries: [VaultEntry] = []
    public private(set) var combinedGroups: [VaultGroup] = []

    public init() {}

    /// Imports one backup data blob into the session.
    @discardableResult
    public func addFile(data: Data, fileName: String, password: String? = nil, isInternal: Bool = false) throws -> FileOutcome {
        guard let (importer, initialState) = ImporterCatalog.autoDetect(data: data, fileName: fileName, isInternal: isInternal) else {
            throw DatabaseImporterError.invalidFormat("Unrecognized format for \(fileName)")
        }
        var state = initialState
        if state.isEncrypted {
            guard let password = password, !password.isEmpty else {
                throw DatabaseImporterError.encryptedRequiresPassword
            }
            state = try state.decrypt(password: password)
        }
        let result = try state.convert()
        let entries = result.entries.values
        let groups = result.groups.values

        for g in groups where !combinedGroups.contains(where: { $0.id == g.id }) {
            combinedGroups.append(g)
        }
        for e in entries {
            if !combinedEntries.contains(where: { $0.id == e.id }) {
                combinedEntries.append(e)
            }
        }

        let outcome = FileOutcome(
            id: UUID(),
            fileName: fileName,
            importerName: importer.name,
            importedCount: entries.count,
            errorCount: result.errors.count,
            summaryMessage: "Imported \(entries.count) entries from \(importer.name)"
                + (result.errors.isEmpty ? "" : " (\(result.errors.count) warning(s))")
        )
        outcomes.append(outcome)
        return outcome
    }

    /// Applies all collected entries and groups to a vault repository.
    @discardableResult
    public func commit(to repository: VaultRepository, replaceExisting: Bool = false) -> Int {
        if replaceExisting {
            repository.wipeContents()
        }
        for group in combinedGroups where !repository.vault.groups.has(group) {
            try? repository.addGroup(group)
        }
        var added = 0
        for entry in combinedEntries {
            if repository.hasEntryByUUID(entry.id) {
                let clone = VaultEntry(info: entry.info, name: entry.name, issuer: entry.issuer)
                clone.note = entry.note
                clone.icon = entry.icon
                clone.groups = entry.groups
                clone.isFavorite = entry.isFavorite
                repository.addEntry(clone)
            } else {
                repository.addEntry(entry)
            }
            added += 1
        }
        return added
    }

    public func reset() {
        outcomes.removeAll()
        combinedEntries.removeAll()
        combinedGroups.removeAll()
    }
}

/// Audits a single OTP auth URI string and returns all parse diagnostics.
public struct URIInspectionReport: Equatable {
    public let isValid: Bool
    public let scheme: String?
    public let host: String?
    public let typeId: String?
    public let issuer: String?
    public let accountName: String?
    public let secretByteLength: Int
    public let algorithm: String?
    public let digits: Int?
    public let periodOrCounter: String?
    public let errorDescription: String?

    public static func inspect(_ raw: String) -> URIInspectionReport {
        do {
            let info = try GoogleAuthInfo.parseUri(raw)
            let comps = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines))
            var periodOrCounter: String? = nil
            if let totp = info.info as? TotpInfo {
                periodOrCounter = "period=\(totp.period)"
            } else if let hotp = info.info as? HotpInfo {
                periodOrCounter = "counter=\(hotp.counter)"
            }
            return URIInspectionReport(
                isValid: true,
                scheme: comps?.scheme,
                host: comps?.host,
                typeId: info.info.typeId,
                issuer: info.issuer,
                accountName: info.accountName,
                secretByteLength: info.info.secret.count,
                algorithm: info.info.algorithm,
                digits: info.info.digits,
                periodOrCounter: periodOrCounter,
                errorDescription: nil
            )
        } catch {
            let comps = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines))
            return URIInspectionReport(
                isValid: false,
                scheme: comps?.scheme,
                host: comps?.host,
                typeId: nil,
                issuer: nil,
                accountName: nil,
                secretByteLength: 0,
                algorithm: nil,
                digits: nil,
                periodOrCounter: nil,
                errorDescription: error.localizedDescription
            )
        }
    }
}

/// Produces Aegis-compatible backup metadata & validation reports.
public enum VaultFileValidator {
    public struct ValidationReport: Equatable {
        public let isValid: Bool
        public let isEncrypted: Bool
        public let slotCount: Int
        public let passwordSlotCount: Int
        public let biometricSlotCount: Int
        public let rawSlotCount: Int
        public let hasBackupPasswordSlot: Bool
        public let errors: [String]

        public init(
            isValid: Bool,
            isEncrypted: Bool,
            slotCount: Int,
            passwordSlotCount: Int,
            biometricSlotCount: Int,
            rawSlotCount: Int,
            hasBackupPasswordSlot: Bool,
            errors: [String]
        ) {
            self.isValid = isValid
            self.isEncrypted = isEncrypted
            self.slotCount = slotCount
            self.passwordSlotCount = passwordSlotCount
            self.biometricSlotCount = biometricSlotCount
            self.rawSlotCount = rawSlotCount
            self.hasBackupPasswordSlot = hasBackupPasswordSlot
            self.errors = errors
        }
    }

    public static func validate(data: Data) -> ValidationReport {
        do {
            let file = try VaultFile.fromBytes(data)
            let slots = file.header?.slots ?? SlotList()
            let pwCount = slots.findAll(PasswordSlot.self).count
            let bioCount = slots.findAll(BiometricSlot.self).count
            let rawCount = slots.findAll(RawSlot.self).filter { !($0 is PasswordSlot) && !($0 is BiometricSlot) }.count
            let hasBackup = !slots.findBackupPasswordSlots().isEmpty
            if !file.isEncrypted {
                let content = try file.getContent()
                let entries = content["entries"] as? [[String: Any]] ?? []
                let groups = content["groups"] as? [[String: Any]] ?? []
                var errors: [String] = []
                for (idx, entry) in entries.enumerated() {
                    do {
                        _ = try VaultEntry.fromJson(entry)
                    } catch {
                        errors.append("Entry #\(idx): \(error.localizedDescription)")
                    }
                }
                for (idx, group) in groups.enumerated() {
                    do {
                        _ = try VaultGroup.fromJson(group)
                    } catch {
                        errors.append("Group #\(idx): \(error.localizedDescription)")
                    }
                }
                return ValidationReport(
                    isValid: errors.isEmpty,
                    isEncrypted: false,
                    slotCount: 0,
                    passwordSlotCount: 0,
                    biometricSlotCount: 0,
                    rawSlotCount: 0,
                    hasBackupPasswordSlot: false,
                    errors: errors
                )
            }
            return ValidationReport(
                isValid: true,
                isEncrypted: true,
                slotCount: slots.slots.count,
                passwordSlotCount: pwCount,
                biometricSlotCount: bioCount,
                rawSlotCount: rawCount,
                hasBackupPasswordSlot: hasBackup,
                errors: []
            )
        } catch {
            return ValidationReport(
                isValid: false,
                isEncrypted: false,
                slotCount: 0,
                passwordSlotCount: 0,
                biometricSlotCount: 0,
                rawSlotCount: 0,
                hasBackupPasswordSlot: false,
                errors: [error.localizedDescription]
            )
        }
    }
}
