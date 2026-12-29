// SPDX-License-Identifier: GPL-3.0-only
//
// SettingsViewModel.swift
// AegisCore
//
// ViewModel coordinating all Aegis preference categories:
// Appearance, Behavior, Security, Backups, Import/Export, Icon Packs, and Audit Log.

import Foundation
import SwiftUI

@MainActor
public final class SettingsViewModel: ObservableObject {
    @Published public var theme: ThemePreference
    @Published public var viewMode: ViewModePreference
    @Published public var codeGrouping: CodeGrouping
    @Published public var showIcons: Bool
    @Published public var showNextCode: Bool
    @Published public var showExpirationState: Bool
    @Published public var accountNamePosition: AccountNamePosition
    @Published public var tapToReveal: Bool
    @Published public var tapToRevealSeconds: Int
    @Published public var highlightEntry: Bool
    @Published public var copyBehavior: CopyBehavior
    @Published public var hapticFeedback: Bool
    @Published public var secureScreen: Bool
    @Published public var autoLockTimeout: Int
    @Published public var backupReminder: Bool
    @Published public var backupsVersionCount: Int

    public let preferences: Preferences

    public init(preferences: Preferences) {
        self.preferences = preferences
        self.theme = preferences.currentTheme
        self.viewMode = preferences.currentViewMode
        self.codeGrouping = preferences.codeGroupSize
        self.showIcons = preferences.isIconVisible
        self.showNextCode = preferences.showNextCode
        self.showExpirationState = preferences.showExpirationState
        self.accountNamePosition = preferences.accountNamePosition
        self.tapToReveal = preferences.isTapToRevealEnabled
        self.tapToRevealSeconds = preferences.tapToRevealTime
        self.highlightEntry = preferences.isEntryHighlightEnabled
        self.copyBehavior = preferences.copyBehavior
        self.hapticFeedback = preferences.isHapticFeedbackEnabled
        self.secureScreen = preferences.isSecureScreenEnabled
        self.autoLockTimeout = preferences.timeout
        self.backupReminder = preferences.isBackupReminderEnabled
        self.backupsVersionCount = preferences.backupsVersionCount
    }

    public func saveAppearance() {
        preferences.currentTheme = theme
        preferences.currentViewMode = viewMode
        preferences.codeGroupSize = codeGrouping
        preferences.isIconVisible = showIcons
        preferences.showNextCode = showNextCode
        preferences.showExpirationState = showExpirationState
        preferences.accountNamePosition = accountNamePosition
    }

    public func saveBehavior() {
        preferences.isTapToRevealEnabled = tapToReveal
        preferences.tapToRevealTime = tapToRevealSeconds
        preferences.isEntryHighlightEnabled = highlightEntry
        preferences.copyBehavior = copyBehavior
        preferences.isHapticFeedbackEnabled = hapticFeedback
    }

    public func saveSecurity() {
        preferences.isSecureScreenEnabled = secureScreen
        preferences.timeout = autoLockTimeout
    }

    public func saveBackups() {
        preferences.isBackupReminderEnabled = backupReminder
        preferences.backupsVersionCount = backupsVersionCount
    }

    public func saveAll() {
        saveAppearance()
        saveBehavior()
        saveSecurity()
        saveBackups()
    }

    public func reloadFromPreferences() {
        theme = preferences.currentTheme
        viewMode = preferences.currentViewMode
        codeGrouping = preferences.codeGroupSize
        showIcons = preferences.isIconVisible
        showNextCode = preferences.showNextCode
        showExpirationState = preferences.showExpirationState
        accountNamePosition = preferences.accountNamePosition
        tapToReveal = preferences.isTapToRevealEnabled
        tapToRevealSeconds = preferences.tapToRevealTime
        highlightEntry = preferences.isEntryHighlightEnabled
        copyBehavior = preferences.copyBehavior
        hapticFeedback = preferences.isHapticFeedbackEnabled
        secureScreen = preferences.isSecureScreenEnabled
        autoLockTimeout = preferences.timeout
        backupReminder = preferences.isBackupReminderEnabled
        backupsVersionCount = preferences.backupsVersionCount
    }

    public var isPauseFocusedAvailable: Bool {
        tapToReveal || highlightEntry
    }

    public var themeColorScheme: ColorScheme? {
        AegisThemeColorMapping.colorScheme(for: theme)
    }
}

/// Non-UI color scheme mapping to avoid UIKit/SwiftUI circular imports in pure logic.
public enum AegisThemeColorMapping {
    public static func prefersDark(theme: ThemePreference, systemIsDark: Bool) -> Bool {
        switch theme {
        case .light: return false
        case .dark, .amoled: return true
        case .system, .systemAmoled: return systemIsDark
        }
    }

    public static func isAmoled(theme: ThemePreference, systemIsDark: Bool) -> Bool {
        switch theme {
        case .amoled: return true
        case .systemAmoled: return systemIsDark
        default: return false
        }
    }

    public static func colorScheme(for theme: ThemePreference) -> ColorScheme? {
        switch theme {
        case .light: return .light
        case .dark, .amoled: return .dark
        case .system, .systemAmoled: return nil
        }
    }
}

/// ViewModel for Export wizard supporting encrypted JSON, plaintext JSON, URI list, HTML, and Migration QR.
@MainActor
public final class ExportViewModel: ObservableObject {
    public enum Format: String, CaseIterable, Identifiable {
        case encryptedJSON = "Encrypted Aegis JSON"
        case plaintextJSON = "Plaintext Aegis JSON"
        case uriList = "Plaintext URI list"
        case htmlReport = "HTML QR report"
        case googleMigration = "Google Authenticator Migration QR"

        public var id: String { rawValue }
    }

    @Published public var format: Format = .encryptedJSON
    @Published public var useCustomPassword: Bool = true
    @Published public var customPassword: String = ""
    @Published public var outputData: Data? = nil
    @Published public var outputText: String = ""
    @Published public var migrationPages: [MigrationBatchPager.PairPage] = []
    @Published public var statusMessage: String? = nil
    @Published public var errorMessage: String? = nil

    public init() {}

    public func generate(for viewModel: VaultViewModel, selectedEntryIDs: Set<UUID>? = nil) {
        errorMessage = nil
        statusMessage = nil
        outputData = nil
        outputText = ""
        migrationPages = []

        let filter: ((VaultEntry) -> Bool)? = selectedEntryIDs.map { ids in
            { ids.contains($0.id) }
        }

        do {
            switch format {
            case .encryptedJSON:
                guard !customPassword.isEmpty else {
                    errorMessage = "Enter an export password."
                    return
                }
                let data = try viewModel.exportAegisVault(password: customPassword, filter: filter)
                outputData = data
                outputText = String(data: data, encoding: .utf8) ?? ""
                statusMessage = "Encrypted export generated (\(data.count) bytes)."
            case .plaintextJSON:
                let data = try viewModel.exportAegisVault(password: nil, filter: filter)
                outputData = data
                outputText = String(data: data, encoding: .utf8) ?? ""
                statusMessage = "Plaintext export generated (\(data.count) bytes)."
            case .uriList:
                let text = viewModel.exportUrisText(filter: filter)
                outputText = text
                outputData = Data(text.utf8)
                statusMessage = "URI list generated."
            case .htmlReport:
                let entries = viewModel.entries.filter { filter?($0) ?? true }
                let html = RichHtmlExportBuilder.build(entries: entries, groups: viewModel.groups)
                outputText = html
                outputData = Data(html.utf8)
                statusMessage = "Rich HTML report generated."
            case .googleMigration:
                let entries = viewModel.entries.filter { filter?($0) ?? true }
                guard !entries.isEmpty else {
                    errorMessage = "No entries to export."
                    return
                }
                let pages = MigrationBatchPager.buildPages(entries: entries)
                migrationPages = pages
                if let first = pages.first, let uri = try? first.export.getUri() {
                    outputText = uri.absoluteString
                }
                statusMessage = "Generated \(pages.count) migration QR page(s)."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
