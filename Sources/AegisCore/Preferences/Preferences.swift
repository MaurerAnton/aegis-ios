// SPDX-License-Identifier: GPL-3.0-only
//
// Preferences.swift
// AegisCore
//
// Faithful Swift port of Aegis `Preferences.java` and all preference enums:
// - AccountNamePosition, CopyBehavior, PassReminderFreq, SortCategory, Theme, ViewMode
// - Preferences (UserDefaults-backed with identical default values, masks, usage counts, timestamps, reminders, backup results)
// - PasswordStrengthEvaluator (heuristic zxcvbn-style 0..4 scoring matching PasswordStrengthHelper)

import Foundation

public enum ThemePreference: Int, Codable, CaseIterable, Identifiable {
    case light = 0
    case dark = 1
    case amoled = 2
    case system = 3
    case systemAmoled = 4

    public var id: Int { rawValue }

    public var title: String {
        switch self {
        case .light: return "Light"
        case .dark: return "Dark"
        case .amoled: return "AMOLED"
        case .system: return "Follow system"
        case .systemAmoled: return "Follow system (AMOLED)"
        }
    }
}

public enum ViewModePreference: Int, Codable, CaseIterable, Identifiable {
    case normal = 0
    case compact = 1
    case small = 2
    case tiles = 3

    public var id: Int { rawValue }

    public var title: String {
        switch self {
        case .normal: return "Normal"
        case .compact: return "Compact"
        case .small: return "Small"
        case .tiles: return "Tiles"
        }
    }

    public var itemOffset: CGFloat {
        switch self {
        case .compact: return 1
        case .tiles: return 4
        default: return 8
        }
    }

    public var spanCount: Int {
        self == .tiles ? 2 : 1
    }

    public func formattedAccountName(_ accountName: String) -> String {
        self == .tiles ? accountName : "(\(accountName))"
    }
}

public enum AccountNamePosition: Int, Codable, CaseIterable, Identifiable {
    case hidden = 0
    case end = 1
    case below = 2

    public var id: Int { rawValue }

    public var title: String {
        switch self {
        case .hidden: return "Hidden"
        case .end: return "At end of issuer"
        case .below: return "Below issuer"
        }
    }
}

public enum CopyBehavior: Int, Codable, CaseIterable, Identifiable {
    case never = 0
    case singleTap = 1
    case doubleTap = 2

    public var id: Int { rawValue }

    public var title: String {
        switch self {
        case .never: return "Never"
        case .singleTap: return "Single tap"
        case .doubleTap: return "Double tap"
        }
    }
}

public enum CodeGrouping: String, Codable, CaseIterable, Identifiable {
    case halves = "HALVES"
    case noGrouping = "NO_GROUPING"
    case twos = "GROUPING_TWOS"
    case threes = "GROUPING_THREES"
    case fours = "GROUPING_FOURS"

    public var id: String { rawValue }

    public var numericValue: Int {
        switch self {
        case .halves: return -1
        case .noGrouping: return -2
        case .twos: return 2
        case .threes: return 3
        case .fours: return 4
        }
    }

    public var title: String {
        switch self {
        case .halves: return "Halves"
        case .noGrouping: return "No grouping"
        case .twos: return "Groups of 2"
        case .threes: return "Groups of 3"
        case .fours: return "Groups of 4"
        }
    }

    /// Formats a numeric or Steam code into display groups matching Aegis `EntryHolder`.
    public func format(_ code: String) -> String {
        guard !code.isEmpty else { return code }
        switch self {
        case .noGrouping:
            return code
        case .halves:
            let mid = code.count / 2
            if code.count % 2 == 0 && mid > 0 {
                return String(code.prefix(mid)) + " " + String(code.suffix(mid))
            }
            return code
        case .twos:
            return Self.chunk(code, size: 2)
        case .threes:
            return Self.chunk(code, size: 3)
        case .fours:
            return Self.chunk(code, size: 4)
        }
    }

    private static func chunk(_ code: String, size: Int) -> String {
        var parts: [String] = []
        var idx = code.startIndex
        while idx < code.endIndex {
            let next = code.index(idx, offsetBy: size, limitedBy: code.endIndex) ?? code.endIndex
            parts.append(String(code[idx..<next]))
            idx = next
        }
        return parts.joined(separator: " ")
    }
}

public enum SortCategory: Int, Codable, CaseIterable, Identifiable {
    case custom = 0
    case account = 1
    case accountReversed = 2
    case issuer = 3
    case issuerReversed = 4
    case usageCount = 5
    case lastUsed = 6

    public var id: Int { rawValue }

    public var title: String {
        switch self {
        case .custom: return "Custom"
        case .account: return "Account name (A-Z)"
        case .accountReversed: return "Account name (Z-A)"
        case .issuer: return "Issuer (A-Z)"
        case .issuerReversed: return "Issuer (Z-A)"
        case .usageCount: return "Usage count"
        case .lastUsed: return "Last used"
        }
    }
}

public enum PassReminderFreq: Int, Codable, CaseIterable, Identifiable {
    case never = 0
    case weekly = 1
    case biweekly = 2
    case monthly = 3
    case quarterly = 4

    public var id: Int { rawValue }

    public var durationMillis: Int64 {
        let weeks: Int64
        switch self {
        case .weekly: weeks = 1
        case .biweekly: weeks = 2
        case .monthly: weeks = 4
        case .quarterly: weeks = 13
        case .never: weeks = 0
        }
        return weeks * 7 * 24 * 60 * 60 * 1000
    }

    public var title: String {
        switch self {
        case .never: return "Never"
        case .weekly: return "Weekly"
        case .biweekly: return "Biweekly"
        case .monthly: return "Monthly"
        case .quarterly: return "Quarterly"
        }
    }
}

/// Aegis Preferences model matching `Preferences.java` 1-to-1.
public final class Preferences {
    public static let autoLockOff = 1 << 0
    public static let autoLockOnBackButton = 1 << 1
    public static let autoLockOnMinimize = 1 << 2
    public static let autoLockOnDeviceLock = 1 << 3

    public static let searchInIssuer = 1 << 0
    public static let searchInName = 1 << 1
    public static let searchInNote = 1 << 2
    public static let searchInGroups = 1 << 3

    public static let backupsVersionsInfinite = -1

    private let defaults: UserDefaults
    private let prefix: String

    public init(defaults: UserDefaults = .standard, namespace: String = "aegis_pref_") {
        self.defaults = defaults
        self.prefix = namespace
        if getPasswordReminderTimestamp() == 0 && defaults.object(forKey: key("pref_password_reminder_counter")) != nil {
            resetPasswordReminderTimestamp()
        }
    }

    private func key(_ name: String) -> String {
        prefix + name
    }

    // MARK: Migration

    public func migratePreferences() {
        let oldKey = key("pref_copy_on_tap")
        if defaults.object(forKey: oldKey) != nil {
            let isEnabled = defaults.bool(forKey: oldKey)
            if isEnabled {
                setCopyBehavior(.singleTap)
            }
            defaults.removeObject(forKey: oldKey)
        }
    }

    // MARK: Behavior

    public var isTapToRevealEnabled: Bool {
        get { defaults.bool(forKey: key("pref_tap_to_reveal")) }
        set { defaults.set(newValue, forKey: key("pref_tap_to_reveal")) }
    }

    public var isGroupMultiselectEnabled: Bool {
        get { defaults.bool(forKey: key("pref_groups_multiselect")) }
        set { defaults.set(newValue, forKey: key("pref_groups_multiselect")) }
    }

    public var isEntryHighlightEnabled: Bool {
        get { defaults.bool(forKey: key("pref_highlight_entry")) }
        set { defaults.set(newValue, forKey: key("pref_highlight_entry")) }
    }

    public var isHapticFeedbackEnabled: Bool {
        get { defaults.object(forKey: key("pref_haptic_feedback")) == nil ? true : defaults.bool(forKey: key("pref_haptic_feedback")) }
        set { defaults.set(newValue, forKey: key("pref_haptic_feedback")) }
    }

    public var isPauseFocusedEnabled: Bool {
        get {
            let deps = isTapToRevealEnabled || isEntryHighlightEnabled
            if !deps { return false }
            return defaults.bool(forKey: key("pref_pause_entry"))
        }
        set { defaults.set(newValue, forKey: key("pref_pause_entry")) }
    }

    public var isPanicTriggerEnabled: Bool {
        get { defaults.bool(forKey: key("pref_panic_trigger")) }
        set { defaults.set(newValue, forKey: key("pref_panic_trigger")) }
    }

    public var isSecureScreenEnabled: Bool {
        get { defaults.object(forKey: key("pref_secure_screen")) == nil ? true : defaults.bool(forKey: key("pref_secure_screen")) }
        set { defaults.set(newValue, forKey: key("pref_secure_screen")) }
    }

    // MARK: Password Reminder

    public var passwordReminderFrequency: PassReminderFreq {
        get {
            let freqKey = key("pref_password_reminder_freq")
            if defaults.object(forKey: freqKey) != nil {
                let val = defaults.integer(forKey: freqKey)
                return PassReminderFreq(rawValue: val) ?? .biweekly
            }
            let legacyEnabled = defaults.object(forKey: key("pref_password_reminder")) == nil
                ? true
                : defaults.bool(forKey: key("pref_password_reminder"))
            return legacyEnabled ? .biweekly : .never
        }
        set {
            defaults.set(newValue.rawValue, forKey: key("pref_password_reminder_freq"))
        }
    }

    public func isPasswordReminderNeeded(currTime: Int64? = nil) -> Bool {
        let freq = passwordReminderFrequency
        if freq == .never { return false }
        let now = currTime ?? Int64(Date().timeIntervalSince1970 * 1000)
        let duration = now - getPasswordReminderTimestamp()
        return duration >= freq.durationMillis
    }

    public func getPasswordReminderTimestamp() -> Int64 {
        defaults.object(forKey: key("pref_password_reminder_counter")) as? Int64
            ?? Int64(defaults.integer(forKey: key("pref_password_reminder_counter")))
    }

    public func setPasswordReminderTimestamp(_ timestamp: Int64) {
        defaults.set(timestamp, forKey: key("pref_password_reminder_counter"))
    }

    public func resetPasswordReminderTimestamp() {
        setPasswordReminderTimestamp(Int64(Date().timeIntervalSince1970 * 1000))
    }

    // MARK: Appearance & Entries

    public var onlyShowNecessaryAccountNames: Bool {
        get { defaults.bool(forKey: key("pref_shared_issuer_account_name")) }
        set { defaults.set(newValue, forKey: key("pref_shared_issuer_account_name")) }
    }

    public var isIconVisible: Bool {
        get { defaults.object(forKey: key("pref_show_icons")) == nil ? true : defaults.bool(forKey: key("pref_show_icons")) }
        set { defaults.set(newValue, forKey: key("pref_show_icons")) }
    }

    public var showNextCode: Bool {
        get { defaults.bool(forKey: key("pref_show_next_code")) }
        set { defaults.set(newValue, forKey: key("pref_show_next_code")) }
    }

    public var showExpirationState: Bool {
        get { defaults.object(forKey: key("pref_expiration_state")) == nil ? true : defaults.bool(forKey: key("pref_expiration_state")) }
        set { defaults.set(newValue, forKey: key("pref_expiration_state")) }
    }

    public var codeGroupSize: CodeGrouping {
        get {
            if let str = defaults.string(forKey: key("pref_code_group_size_string")),
               let grouping = CodeGrouping(rawValue: str) {
                return grouping
            }
            return .threes
        }
        set {
            defaults.set(newValue.rawValue, forKey: key("pref_code_group_size_string"))
        }
    }

    public var isIntroDone: Bool {
        get { defaults.bool(forKey: key("pref_intro")) }
        set { defaults.set(newValue, forKey: key("pref_intro")) }
    }

    // MARK: Auto Lock & Search Masks

    public var autoLockMask: Int {
        get {
            if defaults.object(forKey: key("pref_auto_lock_mask")) == nil {
                let def = Self.autoLockOnBackButton | Self.autoLockOnDeviceLock
                let legacy = defaults.object(forKey: key("pref_auto_lock")) == nil ? true : defaults.bool(forKey: key("pref_auto_lock"))
                return legacy ? def : Self.autoLockOff
            }
            return defaults.integer(forKey: key("pref_auto_lock_mask"))
        }
        set {
            defaults.set(newValue, forKey: key("pref_auto_lock_mask"))
        }
    }

    public var isAutoLockEnabled: Bool {
        autoLockMask != Self.autoLockOff
    }

    public func isAutoLockTypeEnabled(_ type: Int) -> Bool {
        (autoLockMask & type) == type
    }

    public var searchBehaviorMask: Int {
        get {
            if defaults.object(forKey: key("pref_search_behavior_mask")) == nil {
                return Self.searchInIssuer | Self.searchInName
            }
            return defaults.integer(forKey: key("pref_search_behavior_mask"))
        }
        set {
            defaults.set(newValue, forKey: key("pref_search_behavior_mask"))
        }
    }

    public func isSearchBehaviorTypeEnabled(_ type: Int) -> Bool {
        (searchBehaviorMask & type) == type
    }

    public var tapToRevealTime: Int {
        get { defaults.object(forKey: key("pref_tap_to_reveal_time")) == nil ? 30 : defaults.integer(forKey: key("pref_tap_to_reveal_time")) }
        set { defaults.set(newValue, forKey: key("pref_tap_to_reveal_time")) }
    }

    public var currentSortCategory: SortCategory {
        get {
            let raw = defaults.integer(forKey: key("pref_current_sort_category"))
            return SortCategory(rawValue: raw) ?? .custom
        }
        set { defaults.set(newValue.rawValue, forKey: key("pref_current_sort_category")) }
    }

    public var currentTheme: ThemePreference {
        get {
            if defaults.object(forKey: key("pref_current_theme")) == nil { return .system }
            let raw = defaults.integer(forKey: key("pref_current_theme"))
            return ThemePreference(rawValue: raw) ?? .system
        }
        set { defaults.set(newValue.rawValue, forKey: key("pref_current_theme")) }
    }

    public var isDynamicColorsEnabled: Bool {
        get { defaults.bool(forKey: key("pref_dynamic_colors")) }
        set { defaults.set(newValue, forKey: key("pref_dynamic_colors")) }
    }

    public var currentViewMode: ViewModePreference {
        get {
            let raw = defaults.integer(forKey: key("pref_current_view_mode"))
            return ViewModePreference(rawValue: raw) ?? .normal
        }
        set { defaults.set(newValue.rawValue, forKey: key("pref_current_view_mode")) }
    }

    public var accountNamePosition: AccountNamePosition {
        get {
            if defaults.object(forKey: key("pref_account_name_position")) == nil { return .end }
            let raw = defaults.integer(forKey: key("pref_account_name_position"))
            return AccountNamePosition(rawValue: raw) ?? .end
        }
        set { defaults.set(newValue.rawValue, forKey: key("pref_account_name_position")) }
    }

    // MARK: Usage Counts & Last Used Timestamps

    public func getUsageCount(_ uuid: UUID) -> Int {
        getUsageCounts()[uuid] ?? 0
    }

    public func resetUsageCount(_ uuid: UUID) {
        var counts = getUsageCounts()
        counts[uuid] = 0
        setUsageCounts(counts)
    }

    public func incrementUsageCount(_ uuid: UUID) {
        var counts = getUsageCounts()
        counts[uuid] = (counts[uuid] ?? 0) + 1
        setUsageCounts(counts)
    }

    public func clearUsageCount() {
        defaults.removeObject(forKey: key("pref_usage_count"))
    }

    public func getUsageCounts() -> [UUID: Int] {
        var counts: [UUID: Int] = [:]
        guard let raw = defaults.string(forKey: key("pref_usage_count")),
              let data = raw.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return counts
        }
        for item in arr {
            if let uuidStr = item["uuid"] as? String, let uuid = UUID(uuidString: uuidStr) {
                counts[uuid] = item["count"] as? Int ?? 0
            }
        }
        return counts
    }

    public func setUsageCounts(_ counts: [UUID: Int]) {
        let arr: [[String: Any]] = counts.map { [["uuid": $0.key.uuidString.lowercased(), "count": $0.value]].first! }
        if let data = try? JSONSerialization.data(withJSONObject: arr),
           let str = String(data: data, encoding: .utf8) {
            defaults.set(str, forKey: key("pref_usage_count"))
        }
    }

    public func getLastUsedTimestamp(_ uuid: UUID) -> Int64 {
        getLastUsedTimestamps()[uuid] ?? 0
    }

    public func setLastUsedTimestamp(_ uuid: UUID, timestamp: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) {
        var map = getLastUsedTimestamps()
        map[uuid] = timestamp
        setLastUsedTimestamps(map)
    }

    public func getLastUsedTimestamps() -> [UUID: Int64] {
        var timestamps: [UUID: Int64] = [:]
        guard let raw = defaults.string(forKey: key("pref_last_used_timestamps")),
              let data = raw.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return timestamps
        }
        for item in arr {
            if let uuidStr = item["uuid"] as? String, let uuid = UUID(uuidString: uuidStr) {
                let ts = (item["timestamp"] as? Int64) ?? Int64((item["timestamp"] as? Int) ?? 0)
                timestamps[uuid] = ts
            }
        }
        return timestamps
    }

    public func setLastUsedTimestamps(_ timestamps: [UUID: Int64]) {
        let arr: [[String: Any]] = timestamps.map { [["uuid": $0.key.uuidString.lowercased(), "timestamp": $0.value]].first! }
        if let data = try? JSONSerialization.data(withJSONObject: arr),
           let str = String(data: data, encoding: .utf8) {
            defaults.set(str, forKey: key("pref_last_used_timestamps"))
        }
    }

    // MARK: Security & Misc

    public var timeout: Int {
        get { defaults.object(forKey: key("pref_timeout")) == nil ? -1 : defaults.integer(forKey: key("pref_timeout")) }
        set { defaults.set(newValue, forKey: key("pref_timeout")) }
    }

    public var language: String {
        get { defaults.string(forKey: key("pref_lang")) ?? "system" }
        set { defaults.set(newValue, forKey: key("pref_lang")) }
    }

    public var isPinKeyboardEnabled: Bool {
        get { defaults.bool(forKey: key("pref_pin_keyboard")) }
        set { defaults.set(newValue, forKey: key("pref_pin_keyboard")) }
    }

    public var isTimeSyncWarningEnabled: Bool {
        get { defaults.object(forKey: key("pref_warn_time_sync")) == nil ? true : defaults.bool(forKey: key("pref_warn_time_sync")) }
        set { defaults.set(newValue, forKey: key("pref_warn_time_sync")) }
    }

    public var copyBehavior: CopyBehavior {
        get {
            let raw = defaults.integer(forKey: key("pref_current_copy_behavior"))
            return CopyBehavior(rawValue: raw) ?? .never
        }
        set { defaults.set(newValue.rawValue, forKey: key("pref_current_copy_behavior")) }
    }

    public var isMinimizeOnCopyEnabled: Bool {
        get { defaults.bool(forKey: key("pref_minimize_on_copy")) }
        set { defaults.set(newValue, forKey: key("pref_minimize_on_copy")) }
    }

    public var isFocusSearchEnabled: Bool {
        get { defaults.bool(forKey: key("pref_focus_search")) }
        set { defaults.set(newValue, forKey: key("pref_focus_search")) }
    }

    public var groupFilterUUIDs: Set<UUID> {
        get {
            var set = Set<UUID>()
            guard let raw = defaults.string(forKey: key("pref_group_filter_uuids")),
                  let data = raw.data(using: .utf8),
                  let arr = try? JSONSerialization.jsonObject(with: data) as? [String] else {
                return set
            }
            for s in arr {
                if let id = UUID(uuidString: s) { set.insert(id) }
            }
            return set
        }
        set {
            let arr = newValue.map { $0.uuidString.lowercased() }
            if let data = try? JSONSerialization.data(withJSONObject: arr),
               let str = String(data: data, encoding: .utf8) {
                defaults.set(str, forKey: key("pref_group_filter_uuids"))
            }
        }
    }

    // MARK: Backups

    public var isBackupsEnabled: Bool {
        get { defaults.bool(forKey: key("pref_backups")) }
        set {
            defaults.set(newValue, forKey: key("pref_backups"))
            setBuiltInBackupResult(nil)
        }
    }

    public var isBackupReminderEnabled: Bool {
        get { defaults.object(forKey: key("pref_backup_reminder")) == nil ? true : defaults.bool(forKey: key("pref_backup_reminder")) }
        set { defaults.set(newValue, forKey: key("pref_backup_reminder")) }
    }

    public var backupsLocation: String? {
        get { defaults.string(forKey: key("pref_backups_location")) }
        set { defaults.set(newValue, forKey: key("pref_backups_location")) }
    }

    public var backupsVersionCount: Int {
        get { defaults.object(forKey: key("pref_backups_versions")) == nil ? 5 : defaults.integer(forKey: key("pref_backups_versions")) }
        set { defaults.set(newValue, forKey: key("pref_backups_versions")) }
    }

    public var backupVersioningStrategy: BackupsVersioningStrategy {
        guard let loc = backupsLocation, !loc.isEmpty else { return .undefined }
        return loc.hasSuffix("/") ? .multipleBackups : .singleBackup
    }

    public var latestExportTime: Int64 {
        get { Int64(defaults.integer(forKey: key("pref_export_latest"))) }
        set { defaults.set(Int64(newValue), forKey: key("pref_export_latest")) }
    }

    public func setLatestExportTimeNow() {
        latestExportTime = Int64(Date().timeIntervalSince1970 * 1000)
        isBackupsReminderNeeded = false
    }

    public var isBackupsReminderNeeded: Bool {
        get { defaults.bool(forKey: key("pref_backups_reminder_needed")) }
        set { defaults.set(newValue, forKey: key("pref_backups_reminder_needed")) }
    }

    public var isPlaintextBackupWarningDisabled: Bool {
        get { defaults.bool(forKey: key("pref_plaintext_backup_warning_disabled")) }
        set { defaults.set(newValue, forKey: key("pref_plaintext_backup_warning_disabled")) }
    }

    public var isPlaintextBackupWarningNeeded: Bool {
        get { !isPlaintextBackupWarningDisabled && defaults.bool(forKey: key("pref_plaintext_backup_warning_needed")) }
        set { defaults.set(newValue, forKey: key("pref_plaintext_backup_warning_needed")) }
    }

    public struct BackupResult: Codable, Equatable {
        public let time: Int64
        public let error: String?
        public let isPermissionError: Bool
        public var isBuiltIn: Bool

        public init(time: Int64 = Int64(Date().timeIntervalSince1970 * 1000), error: String? = nil, isPermissionError: Bool = false, isBuiltIn: Bool = true) {
            self.time = time
            self.error = error
            self.isPermissionError = isPermissionError
            self.isBuiltIn = isBuiltIn
        }

        public var isSuccessful: Bool { error == nil }
    }

    public var builtInBackupResult: BackupResult? {
        get { getBackupResult(builtIn: true) }
        set { setBackupResult(builtIn: true, result: newValue) }
    }

    private func getBackupResult(builtIn: Bool) -> BackupResult? {
        let k = key(builtIn ? "pref_backups_result_builtin" : "pref_backups_result_android")
        guard let raw = defaults.string(forKey: k),
              let data = raw.data(using: .utf8),
              var res = try? JSONDecoder().decode(BackupResult.self, from: data) else {
            return nil
        }
        res.isBuiltIn = builtIn
        return res
    }

    private func setBackupResult(builtIn: Bool, result: BackupResult?) {
        let k = key(builtIn ? "pref_backups_result_builtin" : "pref_backups_result_android")
        if var res = result {
            res.isBuiltIn = builtIn
            if let data = try? JSONEncoder().encode(res), let str = String(data: data, encoding: .utf8) {
                defaults.set(str, forKey: k)
            }
        } else {
            defaults.removeObject(forKey: k)
        }
    }

    public var erroredBackupResult: BackupResult? {
        if let r = builtInBackupResult, !r.isSuccessful { return r }
        return nil
    }

    public func resetAllForTesting() {
        let allKeys = defaults.dictionaryRepresentation().keys.filter { $0.hasPrefix(prefix) }
        for k in allKeys {
            defaults.removeObject(forKey: k)
        }
    }
}

/// Password strength evaluator matching Aegis `PasswordStrengthHelper.java` score 0..4 and warning feedback.
public enum PasswordStrengthEvaluator {
    public static let maxPasswordLength = 64
    public static let scoreLabels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    public static let scoreColorsHex = ["#FF5252", "#FF5252", "#FFC107", "#8BC34A", "#4CAF50"]

    public struct Evaluation: Equatable {
        public let score: Int
        public let label: String
        public let warning: String?
    }

    private static let commonPasswords: Set<String> = [
        "password", "123456", "12345678", "qwerty", "abc123", "letmein", "admin",
        "welcome", "monkey", "dragon", "master", "sunshine", "princess", "football",
        "iloveyou", "trustno1", "password1", "123456789", "passw0rd", "aegis", "test"
    ]

    public static func evaluate(_ password: String) -> Evaluation {
        if password.isEmpty {
            return Evaluation(score: 0, label: "", warning: nil)
        }
        if password.count > maxPasswordLength {
            return Evaluation(score: 0, label: "Unknown", warning: "Password is very long")
        }
        let lower = password.lowercased()
        if commonPasswords.contains(lower) {
            return Evaluation(score: 0, label: scoreLabels[0], warning: "This is a top-10 common password")
        }
        let uniqueCount = Set(password).count
        let hasLower = password.rangeOfCharacter(from: .lowercaseLetters) != nil
        let hasUpper = password.rangeOfCharacter(from: .uppercaseLetters) != nil
        let hasDigit = password.rangeOfCharacter(from: .decimalDigits) != nil
        let hasSymbol = password.rangeOfCharacter(from: .symbols) != nil

        var entropy = Double(password.count) * 2.2
        if uniqueCount < password.count / 2 { entropy *= 0.6 }
        if hasLower && hasUpper { entropy += 8 }
        if hasDigit { entropy += 6 }
        if hasSymbol { entropy += 8 }

        let score: Int
        let warning: String?
        if password.count < 6 || entropy < 18 {
            score = 0
            warning = "Too short"
        } else if entropy < 32 {
            score = 1
            warning = "Add another word or special character"
        } else if entropy < 48 {
            score = 2
            warning = nil
        } else if entropy < 68 {
            score = 3
            warning = nil
        } else {
            score = 4
            warning = nil
        }
        return Evaluation(score: score, label: scoreLabels[score], warning: warning)
    }
}
