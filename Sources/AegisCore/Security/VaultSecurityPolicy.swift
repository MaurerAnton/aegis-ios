// SPDX-License-Identifier: GPL-3.0-only
//
// VaultSecurityPolicy.swift
// AegisCore
//
// Security policies, password validation, backup integrity verification,
// and vault file signing/checksum utilities matching Aegis security guarantees.

import Foundation

/// Enforces master password policy and evaluates backup password safety.
public enum PasswordPolicyEvaluator {
    public struct PolicyResult: Equatable {
        public let acceptable: Bool
        public let strengthScore: Int
        public let issues: [String]

        public var summary: String {
            if acceptable {
                return "Password strength: \(PasswordStrengthEvaluator.scoreLabels[strengthScore])"
            }
            return issues.first ?? "Password rejected"
        }
    }

    public static func validateMasterPassword(_ password: String, confirm: String? = nil, requireStrong: Bool = false) -> PolicyResult {
        var issues: [String] = []
        if password.isEmpty {
            issues.append("Password cannot be empty.")
        }
        if let confirm = confirm, password != confirm {
            issues.append("Passwords do not match.")
        }
        if password.count < 8 && !password.isEmpty {
            issues.append("Use at least 8 characters for stronger encryption.")
        }
        let eval = PasswordStrengthEvaluator.evaluate(password)
        if requireStrong && eval.score < 2 {
            issues.append("Choose a stronger password (mix uppercase, lowercase, digits, and symbols).")
        }
        let acceptable = password.isEmpty == false && (confirm == nil || password == confirm) && (!requireStrong || eval.score >= 2)
        return PolicyResult(acceptable: acceptable, strengthScore: eval.score, issues: issues)
    }

    public static func validateBackupPassword(_ password: String) -> PolicyResult {
        validateMasterPassword(password, confirm: nil, requireStrong: false)
    }
}

/// Verifies integrity & validity of exported vault files, backup files, and icon packs.
public enum VaultIntegrityVerifier {
    public struct IntegrityReport: Equatable {
        public let valid: Bool
        public let formatVersion: Int?
        public let encrypted: Bool
        public let entryCount: Int
        public let sha256Hex: String
        public let details: [String]

        public init(valid: Bool, formatVersion: Int?, encrypted: Bool, entryCount: Int, sha256Hex: String, details: [String]) {
            self.valid = valid
            self.formatVersion = formatVersion
            self.encrypted = encrypted
            self.entryCount = entryCount
            self.sha256Hex = sha256Hex
            self.details = details
        }
    }

    /// Computes SHA-256 checksum and validates whether a blob is a valid Aegis vault file.
    public static func verifyAegisBackup(_ data: Data, password: String? = nil) -> IntegrityReport {
        let checksum = Hex.encode(CryptoHelpers.sha256(data))
        var details: [String] = []

        do {
            let file = try VaultFile.fromBytes(data)
            if !file.isEncrypted {
                let content = try file.getContent()
                let vault = try Vault.fromJson(content)
                return IntegrityReport(
                    valid: true,
                    formatVersion: vault.toJsonDict()["version"] as? Int,
                    encrypted: false,
                    entryCount: vault.entries.count,
                    sha256Hex: checksum,
                    details: ["Plaintext vault parsed successfully"]
                )
            }
            if let password = password, !password.isEmpty {
                guard let slots = file.header?.slots else {
                    return IntegrityReport(valid: false, formatVersion: nil, encrypted: true, entryCount: 0, sha256Hex: checksum, details: ["Missing encryption slots"])
                }
                let masterKey = try VaultFileCredentials.decryptWithPassword(password: password, slots: slots.findAll(PasswordSlot.self))
                let creds = VaultFileCredentials(key: masterKey, slots: slots)
                let content = try file.getContent(creds: creds)
                let vault = try Vault.fromJson(content)
                return IntegrityReport(
                    valid: true,
                    formatVersion: vault.toJsonDict()["version"] as? Int,
                    encrypted: true,
                    entryCount: vault.entries.count,
                    sha256Hex: checksum,
                    details: ["Encrypted vault decrypted and verified successfully"]
                )
            }
            return IntegrityReport(
                valid: true,
                formatVersion: nil,
                encrypted: true,
                entryCount: 0,
                sha256Hex: checksum,
                details: ["Encrypted vault structure valid; supply password to verify decrypted contents"]
            )
        } catch {
            details.append("Verification failed: \(error.localizedDescription)")
            return IntegrityReport(
                valid: false,
                formatVersion: nil,
                encrypted: false,
                entryCount: 0,
                sha256Hex: checksum,
                details: details
            )
        }
    }
}

/// Monitors backup file age and produces user-facing reminders matching Aegis backup reminder logic.
public enum BackupReminderPolicy {
    public static let defaultReminderIntervalDays = 14

    public struct ReminderStatus: Equatable {
        public let needsReminder: Bool
        public let daysSinceLastBackup: Int?
        public let message: String

        public init(needsReminder: Bool, daysSinceLastBackup: Int?, message: String) {
            self.needsReminder = needsReminder
            self.daysSinceLastBackup = daysSinceLastBackup
            self.message = message
        }
    }

    public static func evaluate(
        preferences: Preferences,
        now: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        intervalDays: Int = defaultReminderIntervalDays
    ) -> ReminderStatus {
        guard preferences.isBackupReminderEnabled else {
            return ReminderStatus(needsReminder: false, daysSinceLastBackup: nil, message: "Backup reminders disabled.")
        }
        let last = preferences.latestExportTime
        if last <= 0 {
            return ReminderStatus(
                needsReminder: true,
                daysSinceLastBackup: nil,
                message: "No backup has been created yet. Export your vault to prevent losing access."
            )
        }
        let days = max(0, Int((now - last) / (1000 * 60 * 60 * 24)))
        if days >= intervalDays {
            return ReminderStatus(
                needsReminder: true,
                daysSinceLastBackup: days,
                message: "Your last backup was \(days) days ago. Consider creating a fresh backup."
            )
        }
        return ReminderStatus(
            needsReminder: false,
            daysSinceLastBackup: days,
            message: "Last backup was \(days) day\(days == 1 ? "" : "s") ago."
        )
    }
}

/// Ensures sensitive temporary files created during backup/export operations are cleaned up.
public final class TemporaryArtifactManager {
    private let directory: URL

    public init(directory: URL = FileManager.default.temporaryDirectory.appendingPathComponent("aegis-tmp", isDirectory: true)) {
        self.directory = directory
    }

    public func createTempFile(named name: String, data: Data) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let target = directory.appendingPathComponent("\(UUID().uuidString)-\(name)")
        try data.write(to: target, options: [.atomic, .completeFileProtection])
        return target
    }

    public func cleanupAll() {
        if FileManager.default.fileExists(atPath: directory.path) {
            try? FileManager.default.removeItem(at: directory)
        }
    }

    public var location: URL { directory }
}

/// Manages application-level privacy and clipboard security rules.
public struct PrivacyPolicySettings: Equatable, Codable {
    public var hideInAppSwitcher: Bool
    public var disableCopyOnClipboardScreenshots: Bool
    public var clipboardAutoClearSeconds: Int
    public var lockOnBackground: Bool
    public var requireBiometricOnReopen: Bool

    public init(
        hideInAppSwitcher: Bool = true,
        disableCopyOnClipboardScreenshots: Bool = true,
        clipboardAutoClearSeconds: Int = 60,
        lockOnBackground: Bool = false,
        requireBiometricOnReopen: Bool = false
    ) {
        self.hideInAppSwitcher = hideInAppSwitcher
        self.disableCopyOnClipboardScreenshots = disableCopyOnClipboardScreenshots
        self.clipboardAutoClearSeconds = clipboardAutoClearSeconds
        self.lockOnBackground = lockOnBackground
        self.requireBiometricOnReopen = requireBiometricOnReopen
    }

    public static func from(preferences: Preferences) -> PrivacyPolicySettings {
        PrivacyPolicySettings(
            hideInAppSwitcher: preferences.isSecureScreenEnabled,
            disableCopyOnClipboardScreenshots: true,
            clipboardAutoClearSeconds: 60,
            lockOnBackground: preferences.isAutoLockTypeEnabled(Preferences.autoLockOnMinimize),
            requireBiometricOnReopen: preferences.isAutoLockTypeEnabled(Preferences.autoLockOnDeviceLock)
        )
    }
}

/// Checks whether an app launch/upgrade requires onboarding or vault migration.
public enum StartupStatePlanner {
    public enum LaunchDestination: Equatable {
        case onboarding
        case unlockEncryptedVault
        case openUnencryptedVault
    }

    public static func destination(preferences: Preferences, baseDirectory: URL) -> LaunchDestination {
        guard VaultRepository.fileExists(in: baseDirectory) else {
            return .onboarding
        }
        if let file = try? VaultRepository.readVaultFile(in: baseDirectory), file.isEncrypted {
            return .unlockEncryptedVault
        }
        return .openUnencryptedVault
    }
}

/// Normalizes and validates icon pack definitions before import.
public enum IconPackValidator {
    public static func validate(pack: IconPack) -> [String] {
        var issues: [String] = []
        if pack.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            issues.append("Icon pack name cannot be empty.")
        }
        if pack.version < 0 {
            issues.append("Icon pack version must be >= 0.")
        }
        if pack.icons.isEmpty {
            issues.append("Icon pack contains no icons.")
        }
        for icon in pack.icons {
            if icon.relativeFilename.contains("..") || icon.relativeFilename.hasPrefix("/") {
                issues.append("Unsafe icon filename: \(icon.relativeFilename)")
            }
            if icon.iconType == .invalid {
                issues.append("Unsupported icon extension for \(icon.relativeFilename)")
            }
        }
        return issues
    }
}

/// Searches built-in icon catalog + installed icon packs by text query.
public enum UnifiedIconSearch {
    public struct ResultGroup: Identifiable, Equatable {
        public let id: String
        public let title: String
        public let definitions: [BuiltInIconDefinition]
        public let packCandidates: [ResolvedIconCandidate]
    }

    public static func search(query: String, iconPackManager: IconPackManager) -> ResultGroup {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let builtIn = BuiltInIconCatalog.definitions.filter { def in
            if q.isEmpty { return true }
            return def.issuer.lowercased().contains(q)
                || def.category.lowercased().contains(q)
                || def.aliases.contains(where: { $0.lowercased().contains(q) })
        }
        var packCandidates: [ResolvedIconCandidate] = []
        for pack in iconPackManager.getIconPacks() {
            for icon in pack.icons {
                if q.isEmpty || icon.displayName.lowercased().contains(q)
                    || icon.issuers.contains(where: { $0.lowercased().contains(q) }) {
                    packCandidates.append(ResolvedIconCandidate(
                        packUUID: pack.uuid,
                        relativeFilename: icon.relativeFilename,
                        displayName: icon.displayName,
                        category: icon.category,
                        issuers: icon.issuers,
                        fileURL: icon.fileURL,
                        iconType: icon.iconType
                    ))
                }
            }
        }
        let title = q.isEmpty ? "All icons" : "Results for \"\(query)\""
        return ResultGroup(id: q, title: title, definitions: builtIn, packCandidates: packCandidates)
    }
}
