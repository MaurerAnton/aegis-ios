// SPDX-License-Identifier: GPL-3.0-only
//
// VaultViewModel.swift
// AegisCore
//
// Full ViewModel and service layer for Aegis:
// - LocalAuthentication + Keychain-backed BiometricSlot vault lock/unlock
// - VaultViewModel: unlock, lock, entries CRUD, groups, search, sorting, multi-select,
//   tap-to-reveal, HOTP counter increment, usage tracking, auto-lock timeout, export/import, backups, icon packs

import Foundation
import LocalAuthentication
import Security

public enum VaultLockState: Equatable {
    case locked
    case setupRequired
    case unlocked
}

public enum VaultAuthError: Error, LocalizedError {
    case wrongPassword
    case biometricsUnavailable
    case biometricsFailed(String)
    case vaultNotFound
    case exportFailed(String)
    case importFailed(String)

    public var errorDescription: String? {
        switch self {
        case .wrongPassword: return "Incorrect password"
        case .biometricsUnavailable: return "Biometric authentication unavailable"
        case .biometricsFailed(let msg): return "Biometric authentication failed: \(msg)"
        case .vaultNotFound: return "Vault file not found"
        case .exportFailed(let msg): return "Export failed: \(msg)"
        case .importFailed(let msg): return "Import failed: \(msg)"
        }
    }
}

/// Keychain helper for storing biometric-protected slot secret material.
public enum KeychainHelper {
    private static let service = "com.maureranton.aegis.biometrics"

    public static func save(key: String, data: Data) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        return status == errSecSuccess
    }

    public static func load(key: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    public static func delete(key: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(query as CFDictionary)
    }
}

/// Biometric authenticator wrapper around LocalAuthentication.
public protocol BiometricAuthenticating {
    var biometryType: LABiometryType { get }
    func canEvaluateBiometrics() -> Bool
    func authenticate(reason: String, completion: @escaping (Bool, Error?) -> Void)
}

public final class DefaultBiometricAuthenticator: BiometricAuthenticating {
    public init() {}

    public var biometryType: LABiometryType {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        return context.biometryType
    }

    public func canEvaluateBiometrics() -> Bool {
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    public func authenticate(reason: String, completion: @escaping (Bool, Error?) -> Void) {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            completion(false, error)
            return
        }
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, err in
            DispatchQueue.main.async {
                completion(success, err)
            }
        }
    }
}

/// Main Aegis Vault ViewModel handling security, entries, groups, filtering, sorting, import/export, and backups.
@MainActor
public final class VaultViewModel: ObservableObject {
    @Published public var lockState: VaultLockState = .setupRequired
    @Published public var entries: [VaultEntry] = []
    @Published public var groups: [VaultGroup] = []
    @Published public var selectedGroupFilter: Set<UUID> = [] // empty means "All"
    @Published public var searchText: String = ""
    @Published public var selectedEntryIDs: Set<UUID> = []
    @Published public var isSelectionMode: Bool = false
    @Published public var revealedEntryID: UUID? = nil
    @Published public var revealedUntil: Date? = nil
    @Published public var highlightedEntryID: UUID? = nil
    @Published public var errorMessage: String? = nil
    @Published public var statusMessage: String? = nil
    @Published public var biometricsEnabled: Bool = false
    @Published public var lastUnlockActivity: Date = Date()

    public let baseDirectory: URL
    public let preferences: Preferences
    public let auditLog: AuditLogRepository
    public let backupManager: VaultBackupManager
    public let biometricAuth: BiometricAuthenticating
    public private(set) var iconPackManager: IconPackManager
    public private(set) var repository: VaultRepository

    private var revealTimer: Timer?
    private var tickTimer: Timer?
    @Published public var currentDate: Date = Date()

    public init(
        baseDirectory: URL,
        preferences: Preferences = Preferences(),
        biometricAuth: BiometricAuthenticating = DefaultBiometricAuthenticator()
    ) {
        self.baseDirectory = baseDirectory
        self.preferences = preferences
        self.biometricAuth = biometricAuth
        self.auditLog = AuditLogRepository(storageURL: baseDirectory.appendingPathComponent("audit_log.json"))
        self.backupManager = VaultBackupManager()
        self.iconPackManager = IconPackManager(baseDirectory: baseDirectory)
        let emptyVault = Vault()
        self.repository = VaultRepository(baseDirectory: baseDirectory, vault: emptyVault, creds: nil)
        self.selectedGroupFilter = preferences.groupFilterUUIDs
        checkInitialState()
    }

    deinit {
        revealTimer?.invalidate()
        tickTimer?.invalidate()
    }

    /// Checks whether a vault file exists, whether it is encrypted, and sets initial `lockState`.
    public func checkInitialState() {
        if VaultRepository.fileExists(in: baseDirectory) {
            do {
                let file = try VaultRepository.readVaultFile(in: baseDirectory)
                if file.isEncrypted {
                    biometricsEnabled = file.header?.slots?.has(BiometricSlot.self) == true
                        && KeychainHelper.load(key: "biometric_wrap_key") != nil
                    lockState = .locked
                } else {
                    if let repo = try? VaultRepository.fromFile(in: baseDirectory, file: file, creds: nil) {
                        self.repository = repo
                    }
                    lockState = .unlocked
                    refreshFromRepository()
                    startTickerIfNeeded()
                }
            } catch {
                lockState = .setupRequired
            }
        } else {
            lockState = .setupRequired
        }
    }

    // MARK: - Setup, Unlock, Lock

    /// Creates a new vault encrypted with `password`. If `enableBiometrics` is true, also creates a BiometricSlot
    /// wrapping the master key with a Keychain-stored random key.
    public func createEncryptedVault(password: String, enableBiometrics: Bool = false) throws {
        guard !password.isEmpty else {
            throw VaultAuthError.wrongPassword
        }
        let vault = Vault()
        var creds = try VaultFileCredentials.createWithPassword(password)
        if enableBiometrics {
            creds = try attachBiometricSlot(to: creds)
        }
        let repo = VaultRepository(baseDirectory: baseDirectory, vault: vault, creds: creds)
        try repo.save()
        self.repository = repo
        self.biometricsEnabled = enableBiometrics
        self.lockState = .unlocked
        preferences.isIntroDone = true
        preferences.resetPasswordReminderTimestamp()
        auditLog.addVaultUnlockedEvent()
        refreshFromRepository()
        startTickerIfNeeded()
    }

    /// Creates an unencrypted plaintext vault (when user skips encryption in onboarding).
    public func createPlaintextVault() throws {
        let vault = Vault()
        let repo = VaultRepository(baseDirectory: baseDirectory, vault: vault, creds: nil)
        try repo.save()
        self.repository = repo
        self.biometricsEnabled = false
        self.lockState = .unlocked
        preferences.isIntroDone = true
        refreshFromRepository()
        startTickerIfNeeded()
    }

    public func unlockWithPassword(_ password: String) throws {
        let file = try VaultRepository.readVaultFile(in: baseDirectory)
        guard let slots = file.header?.slots else {
            throw VaultAuthError.wrongPassword
        }
        let pwSlots = slots.findAll(PasswordSlot.self)
        do {
            let masterKey = try VaultFileCredentials.decryptWithPassword(password: password, slots: pwSlots)
            let creds = VaultFileCredentials(key: masterKey, slots: slots)
            let repo = try VaultRepository.fromFile(in: baseDirectory, file: file, creds: creds)
            self.repository = repo
            self.biometricsEnabled = slots.has(BiometricSlot.self) && KeychainHelper.load(key: "biometric_wrap_key") != nil
            self.lockState = .unlocked
            self.lastUnlockActivity = Date()
            auditLog.addVaultUnlockedEvent()
            refreshFromRepository()
            startTickerIfNeeded()
            // Repair unencrypted state if needed
            if !file.isEncrypted {
                try? repository.save()
            }
        } catch {
            auditLog.addVaultUnlockFailedPasswordEvent()
            throw VaultAuthError.wrongPassword
        }
    }

    public func unlockWithBiometrics() {
        guard biometricAuth.canEvaluateBiometrics() else {
            errorMessage = "Biometrics are not available on this device"
            return
        }
        biometricAuth.authenticate(reason: "Unlock your Aegis vault") { [weak self] success, error in
            guard let self = self else { return }
            guard success else {
                self.auditLog.addVaultUnlockFailedBiometricsEvent()
                self.errorMessage = error?.localizedDescription ?? "Biometric authentication failed"
                return
            }
            do {
                let file = try VaultRepository.readVaultFile(in: self.baseDirectory)
                guard let slots = file.header?.slots,
                      let wrapKey = KeychainHelper.load(key: "biometric_wrap_key"),
                      let bioSlot = slots.find(BiometricSlot.self) else {
                    throw VaultAuthError.biometricsUnavailable
                }
                let masterKey = try bioSlot.getKey(cipherKey: wrapKey)
                let creds = VaultFileCredentials(key: masterKey, slots: slots)
                let repo = try VaultRepository.fromFile(in: self.baseDirectory, file: file, creds: creds)
                self.repository = repo
                self.lockState = .unlocked
                self.lastUnlockActivity = Date()
                self.auditLog.addVaultUnlockedEvent()
                self.refreshFromRepository()
                self.startTickerIfNeeded()
            } catch {
                self.errorMessage = "Biometric unlock failed: \(error.localizedDescription)"
            }
        }
    }

    private func attachBiometricSlot(to creds: VaultFileCredentials) throws -> VaultFileCredentials {
        let wrapKey = CryptoUtils.generateKey()
        let bioSlot = BiometricSlot()
        try bioSlot.setKey(masterKey: creds.key, cipherKey: wrapKey)
        _ = KeychainHelper.save(key: "biometric_wrap_key", data: wrapKey)
        var slots = creds.slots
        slots.add(bioSlot)
        return VaultFileCredentials(key: creds.key, slots: slots)
    }

    public func setBiometricsEnabled(_ enabled: Bool, currentPassword: String? = nil) throws {
        guard let creds = repository.getCredentials() else { return }
        var updated = creds
        if enabled {
            updated = try attachBiometricSlot(to: updated)
            biometricsEnabled = true
        } else {
            var slots = updated.slots
            slots.slots.removeAll { $0 is BiometricSlot }
            updated = VaultFileCredentials(key: updated.key, slots: slots)
            KeychainHelper.delete(key: "biometric_wrap_key")
            biometricsEnabled = false
        }
        repository.setCredentials(updated)
        try repository.save()
    }

    public func changePassword(currentPassword: String, newPassword: String) throws {
        guard !newPassword.isEmpty else {
            throw VaultAuthError.wrongPassword
        }
        let file = try VaultRepository.readVaultFile(in: baseDirectory)
        guard let slots = file.header?.slots else { return }
        let pwSlots = slots.findAll(PasswordSlot.self)
        let masterKey = try VaultFileCredentials.decryptWithPassword(password: currentPassword, slots: pwSlots)
        let oldCreds = VaultFileCredentials(key: masterKey, slots: slots)
        let newCreds = try oldCreds.addingPasswordSlot(newPassword, isBackup: false)
        repository.setCredentials(newCreds)
        try repository.save()
        preferences.resetPasswordReminderTimestamp()
    }

    public func lock() {
        guard repository.isEncryptionEnabled else { return }
        revealTimer?.invalidate()
        revealedEntryID = nil
        revealedUntil = nil
        highlightedEntryID = nil
        isSelectionMode = false
        selectedEntryIDs.removeAll()
        entries = []
        groups = []
        lockState = .locked
    }

    public func recordActivity() {
        lastUnlockActivity = Date()
    }

    public func handleLifecycleInactivity() {
        guard lockState == .unlocked, repository.isEncryptionEnabled else { return }
        let timeout = preferences.timeout
        if timeout >= 0 {
            let elapsed = Date().timeIntervalSince(lastUnlockActivity)
            if elapsed >= Double(timeout) {
                lock()
            }
        } else if preferences.isAutoLockTypeEnabled(Preferences.autoLockOnMinimize) {
            lock()
        }
    }

    // MARK: - Refreshing & Persistence

    public func refreshFromRepository() {
        entries = repository.getEntries()
        groups = repository.getGroups()
    }

    public func save() {
        do {
            try repository.save()
        } catch {
            errorMessage = "Failed to save vault: \(error.localizedDescription)"
        }
    }

    // MARK: - Filtered & Sorted Entries

    /// Entries filtered by search query, group filter, and sorted according to preference.
    public var visibleEntries: [VaultEntry] {
        var result = entries

        // Group filtering
        if !selectedGroupFilter.isEmpty {
            result = result.filter { entry in
                !entry.groups.isDisjoint(with: selectedGroupFilter)
            }
        }

        // Search filtering
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !query.isEmpty {
            let mask = preferences.searchBehaviorMask
            let searchIssuer = (mask & Preferences.searchInIssuer) != 0
            let searchName = (mask & Preferences.searchInName) != 0
            let searchNote = (mask & Preferences.searchInNote) != 0
            let searchGroups = (mask & Preferences.searchInGroups) != 0

            result = result.filter { entry in
                if searchIssuer && entry.issuer.lowercased().contains(query) { return true }
                if searchName && entry.name.lowercased().contains(query) { return true }
                if searchNote && entry.note.lowercased().contains(query) { return true }
                if searchGroups {
                    for gid in entry.groups {
                        if let g = repository.findGroupByUUID(gid), g.name.lowercased().contains(query) {
                            return true
                        }
                    }
                }
                return false
            }
        }

        // Sorting
        let sort = preferences.currentSortCategory
        switch sort {
        case .custom:
            break
        case .account:
            result.sort { lhs, rhs in
                let cmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                if cmp != .orderedSame { return cmp == .orderedAscending }
                return lhs.issuer.localizedCaseInsensitiveCompare(rhs.issuer) == .orderedAscending
            }
        case .accountReversed:
            result.sort { lhs, rhs in
                let cmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                if cmp != .orderedSame { return cmp == .orderedDescending }
                return lhs.issuer.localizedCaseInsensitiveCompare(rhs.issuer) == .orderedAscending
            }
        case .issuer:
            result.sort { lhs, rhs in
                let cmp = lhs.issuer.localizedCaseInsensitiveCompare(rhs.issuer)
                if cmp != .orderedSame { return cmp == .orderedAscending }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        case .issuerReversed:
            result.sort { lhs, rhs in
                let cmp = lhs.issuer.localizedCaseInsensitiveCompare(rhs.issuer)
                if cmp != .orderedSame { return cmp == .orderedDescending }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        case .usageCount:
            result.sort { lhs, rhs in
                let lc = preferences.getUsageCount(lhs.id)
                let rc = preferences.getUsageCount(rhs.id)
                if lc != rc { return lc > rc }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        case .lastUsed:
            result.sort { lhs, rhs in
                let lt = preferences.getLastUsedTimestamp(lhs.id)
                let rt = preferences.getLastUsedTimestamp(rhs.id)
                if lt != rt { return lt > rt }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        }
        return result
    }

    // MARK: - Entry Operations

    @discardableResult
    public func addEntry(issuer: String, name: String, info: OtpInfo, note: String = "", groupIDs: Set<UUID> = []) -> VaultEntry {
        let entry = VaultEntry(info: info, name: name, issuer: issuer)
        entry.note = note
        entry.groups = groupIDs
        repository.addEntry(entry)
        save()
        refreshFromRepository()
        return entry
    }

    public func updateEntry(_ entry: VaultEntry) {
        _ = try? repository.replaceEntry(entry)
        save()
        refreshFromRepository()
    }

    public func deleteEntry(_ entry: VaultEntry) {
        _ = try? repository.removeEntry(entry)
        selectedEntryIDs.remove(entry.id)
        save()
        refreshFromRepository()
    }

    public func deleteEntries(_ ids: Set<UUID>) {
        for id in ids {
            if let entry = entries.first(where: { $0.id == id }) {
                _ = try? repository.removeEntry(entry)
            }
        }
        selectedEntryIDs.removeAll()
        isSelectionMode = false
        save()
        refreshFromRepository()
    }

    public func toggleFavorite(_ entry: VaultEntry) {
        entry.isFavorite.toggle()
        save()
    }

    public func moveEntry(_ entry: VaultEntry, to target: VaultEntry) {
        try? repository.moveEntry(entry, to: target)
        save()
        refreshFromRepository()
    }

    /// Generates the code for an entry, increments HOTP counter if applicable, updates usage stats,
    /// and returns the raw code string.
    public func generateCode(for entry: VaultEntry) -> String? {
        do {
            let code = try entry.info.getOtp()
            if let hotp = entry.info as? HotpInfo {
                try? hotp.incrementCounter()
            }
            preferences.incrementUsageCount(entry.id)
            preferences.setLastUsedTimestamp(entry.id)
            entry.usageCount = preferences.getUsageCount(entry.id)
            entry.lastUsedTimestamp = preferences.getLastUsedTimestamp(entry.id)
            save()
            return code
        } catch {
            return nil
        }
    }

    /// Formats an OTP code according to the user's `codeGroupSize` preference.
    public func formattedCode(for entry: VaultEntry) -> String {
        guard let raw = try? entry.info.getOtp() else { return "------" }
        return preferences.codeGroupSize.format(raw)
    }

    /// Returns the next code for TOTP entries (for "Show next code" setting).
    public func nextCode(for entry: VaultEntry) -> String? {
        guard let totp = entry.info as? TotpInfo else { return nil }
        let nextTime = Int64(floor(currentDate.timeIntervalSince1970)) + Int64(totp.period)
        guard let raw = try? totp.getOtp(time: nextTime) else { return nil }
        return preferences.codeGroupSize.format(raw)
    }

    /// Remaining seconds until next TOTP rotation for an entry.
    public func secondsRemaining(for entry: VaultEntry) -> Int {
        guard let totp = entry.info as? TotpInfo else { return 0 }
        let periodMs = Int64(totp.period) * 1000
        let nowMs = Int64(floor(currentDate.timeIntervalSince1970 * 1000))
        let remMs = periodMs - (nowMs % periodMs)
        return max(0, Int((remMs + 999) / 1000))
    }

    // MARK: - Tap to Reveal & Highlight

    public func handleTapToReveal(entryID: UUID) {
        if revealedEntryID == entryID {
            revealedEntryID = nil
            revealedUntil = nil
            revealTimer?.invalidate()
            return
        }
        revealedEntryID = entryID
        let duration = TimeInterval(max(1, preferences.tapToRevealTime))
        revealedUntil = Date().addingTimeInterval(duration)
        revealTimer?.invalidate()
        revealTimer = Timer.scheduledTimer(withTimeInterval: duration, repeats: false) { [weak self] _ in
            Task { @MainActor in
                self?.revealedEntryID = nil
                self?.revealedUntil = nil
            }
        }
    }

    public func highlight(entryID: UUID) {
        highlightedEntryID = entryID
    }

    public var isPausedForRevealOrHighlight: Bool {
        guard preferences.isPauseFocusedEnabled else { return false }
        return revealedEntryID != nil || highlightedEntryID != nil
    }

    // MARK: - Groups

    @discardableResult
    public func addGroup(name: String) -> VaultGroup? {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let group = VaultGroup(name: trimmed)
        do {
            try repository.addGroup(group)
            save()
            refreshFromRepository()
            return group
        } catch {
            errorMessage = "\(error.localizedDescription)"
            return nil
        }
    }

    public func renameGroup(_ group: VaultGroup, newName: String) {
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var updated = group
        updated.name = trimmed
        _ = try? repository.vault.groups.replace(updated)
        save()
        refreshFromRepository()
    }

    public func deleteGroup(_ group: VaultGroup) {
        try? repository.removeGroup(group)
        selectedGroupFilter.remove(group.id)
        preferences.groupFilterUUIDs = selectedGroupFilter
        save()
        refreshFromRepository()
    }

    public func assignGroup(_ groupID: UUID, to entries: [VaultEntry]) {
        for entry in entries {
            entry.addGroup(groupID)
        }
        save()
        refreshFromRepository()
    }

    public func removeGroup(_ groupID: UUID, from entries: [VaultEntry]) {
        for entry in entries {
            entry.removeGroup(groupID)
        }
        save()
        refreshFromRepository()
    }

    // MARK: - Multi-select

    public func toggleSelectionMode() {
        isSelectionMode.toggle()
        if !isSelectionMode {
            selectedEntryIDs.removeAll()
        }
    }

    public func toggleSelection(for entryID: UUID) {
        if selectedEntryIDs.contains(entryID) {
            selectedEntryIDs.remove(entryID)
        } else {
            selectedEntryIDs.insert(entryID)
        }
    }

    // MARK: - Import, Export & Backups

    public func exportAegisVault(password: String? = nil, filter: ((VaultEntry) -> Bool)? = nil) throws -> Data {
        if let password = password, !password.isEmpty {
            let newCreds = try VaultFileCredentials.createWithPassword(password)
            let data = try repository.export(creds: newCreds, filter: filter)
            preferences.setLatestExportTimeNow()
            auditLog.addVaultExportedEvent()
            return data
        }
        let data = try repository.export(creds: nil, filter: filter)
        preferences.setLatestExportTimeNow()
        auditLog.addVaultExportedEvent()
        return data
    }

    public func exportUrisText(filter: ((VaultEntry) -> Bool)? = nil) -> String {
        preferences.setLatestExportTimeNow()
        auditLog.addVaultExportedEvent()
        return repository.exportGoogleUris(filter: filter)
    }

    public func exportHtmlReport(filter: ((VaultEntry) -> Bool)? = nil) -> String {
        preferences.setLatestExportTimeNow()
        auditLog.addVaultExportedEvent()
        return repository.exportHtml(filter: filter)
    }

    public func exportGoogleMigrationURI(for entries: [VaultEntry]) throws -> URL {
        let url = try repository.exportGoogleMigrationUri(entries: entries)
        preferences.setLatestExportTimeNow()
        auditLog.addVaultExportedEvent()
        return url
    }

    public func importEntries(from data: Data, fileName: String? = nil, password: String? = nil, replaceExisting: Bool = false) throws -> (imported: Int, errors: [DatabaseImporterEntryException]) {
        guard let (_, initialState) = ImporterCatalog.autoDetect(data: data, fileName: fileName) else {
            throw VaultAuthError.importFailed("Unrecognized backup format")
        }
        var state = initialState
        if state.isEncrypted {
            guard let password = password, !password.isEmpty else {
                throw VaultAuthError.wrongPassword
            }
            state = try state.decrypt(password: password)
        }
        let result = try state.convert()
        let importedEntries = result.entries.values
        if replaceExisting {
            repository.wipeContents()
        }
        for group in result.groups.values {
            if !repository.vault.groups.has(group) {
                try? repository.addGroup(group)
            }
        }
        for entry in importedEntries {
            // Avoid exact UUID collisions
            if repository.hasEntryByUUID(entry.id) {
                let copied = VaultEntry(info: entry.info, name: entry.name, issuer: entry.issuer)
                copied.note = entry.note
                copied.icon = entry.icon
                copied.groups = entry.groups
                repository.addEntry(copied)
            } else {
                repository.addEntry(entry)
            }
        }
        save()
        refreshFromRepository()
        return (importedEntries.count, result.errors)
    }

    public func runBackup(directory: URL, date: Date = Date()) throws -> URL {
        let strategy: BackupsVersioningStrategy = directory.pathExtension.isEmpty ? .multipleBackups : .singleBackup
        let data = try repository.export(creds: repository.getCredentials()?.exportable())
        let url = try backupManager.createBackup(
            vaultData: data,
            strategy: strategy,
            directory: directory,
            versionsToKeep: preferences.backupsVersionCount,
            date: date
        )
        preferences.builtInBackupResult = Preferences.BackupResult(error: nil, isBuiltIn: true)
        auditLog.addBackupCreatedEvent()
        return url
    }

    // MARK: - Ticker

    private func startTickerIfNeeded() {
        if tickTimer != nil { return }
        tickTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self = self, !self.isPausedForRevealOrHighlight else { return }
                self.currentDate = Date()
            }
        }
    }

    public func forceTickNow(_ date: Date = Date()) {
        currentDate = date
    }
}
