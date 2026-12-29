// SPDX-License-Identifier: GPL-3.0-only
//
// SettingsView.swift
// AegisApp
//
// Full settings screen matching Aegis `PreferencesActivity`, `AppearancePreferencesFragment`,
// `BehaviorPreferencesFragment`, `SecurityPreferencesFragment`, `IconPacksManagerFragment`,
// `BackupsPreferencesFragment`, `ImportExportPreferencesFragment`, `AuditLogPreferencesFragment`.

import SwiftUI
import UniformTypeIdentifiers
import AegisCore

struct SettingsView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var showAbout = false
    @State private var showExport = false
    @State private var showImport = false
    @State private var showBackups = false
    @State private var showAuditLog = false
    @State private var showStats = false
    @State private var showChangelog = false
    @State private var showTimeSync = false
    @State private var showMigration = false
    @State private var showPanicWipe = false
    @State private var showChangePassword = false
    @State private var currentPassword = ""
    @State private var newPassword = ""
    @State private var confirmNewPassword = ""
    @State private var passwordChangeMessage: String? = nil

    @State private var showIconImporter = false
    @State private var iconPackError: String? = nil

    var body: some View {
        NavigationStack {
            Form {
                appearanceSection
                behaviorSection
                securitySection
                iconPacksSection
                backupsSection
                importExportSection
                auditLogSection
                aboutSection
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("settings_done_button")
                }
            }
            .sheet(isPresented: $showAbout) { AboutView() }
            .sheet(isPresented: $showExport) { ExportView(viewModel: viewModel) }
            .sheet(isPresented: $showImport) { ImportFileView(viewModel: viewModel) }
            .sheet(isPresented: $showBackups) { BackupsView(viewModel: viewModel) }
            .sheet(isPresented: $showAuditLog) { AuditLogFullView(viewModel: viewModel) }
            .sheet(isPresented: $showStats) { VaultStatsAndAuditView(viewModel: viewModel) }
            .sheet(isPresented: $showChangelog) { ChangelogAndLicensesView() }
            .sheet(isPresented: $showTimeSync) { TimeSyncCheckView() }
            .sheet(isPresented: $showMigration) { MigrationWizardView(viewModel: viewModel) }
            .sheet(isPresented: $showPanicWipe) { PanicWipeView(viewModel: viewModel) }
            .sheet(isPresented: $showChangePassword) { changePasswordSheet }
            .fileImporter(
                isPresented: $showIconImporter,
                allowedContentTypes: [.zip],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    guard let url = urls.first else { return }
                    let secured = url.startAccessingSecurityScopedResource()
                    defer { if secured { url.stopAccessingSecurityScopedResource() } }
                    do {
                        let pack = try viewModel.iconPackManager.importPack(from: url)
                        viewModel.statusMessage = "Imported icon pack: \(pack.name)"
                    } catch {
                        iconPackError = error.localizedDescription
                    }
                case .failure(let err):
                    iconPackError = err.localizedDescription
                }
            }
        }
    }

    // MARK: Appearance

    private var appearanceSection: some View {
        Section("Appearance") {
            Picker("Theme", selection: Binding(
                get: { viewModel.preferences.currentTheme },
                set: { viewModel.preferences.currentTheme = $0; viewModel.objectWillChange.send() }
            )) {
                ForEach(ThemePreference.allCases) { theme in
                    Text(theme.title).tag(theme)
                }
            }
            .accessibilityIdentifier("settings_theme_picker")

            Picker("View mode", selection: Binding(
                get: { viewModel.preferences.currentViewMode },
                set: { viewModel.preferences.currentViewMode = $0; viewModel.objectWillChange.send() }
            )) {
                ForEach(ViewModePreference.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .accessibilityIdentifier("settings_view_mode_picker")

            Picker("Code grouping", selection: Binding(
                get: { viewModel.preferences.codeGroupSize },
                set: { viewModel.preferences.codeGroupSize = $0; viewModel.objectWillChange.send() }
            )) {
                ForEach(CodeGrouping.allCases) { grouping in
                    Text(grouping.title).tag(grouping)
                }
            }
            .accessibilityIdentifier("settings_code_grouping_picker")

            Toggle("Show icons", isOn: Binding(
                get: { viewModel.preferences.isIconVisible },
                set: { viewModel.preferences.isIconVisible = $0; viewModel.objectWillChange.send() }
            ))
            .accessibilityIdentifier("settings_show_icons_toggle")

            Toggle("Show next code", isOn: Binding(
                get: { viewModel.preferences.showNextCode },
                set: { viewModel.preferences.showNextCode = $0; viewModel.objectWillChange.send() }
            ))
            .accessibilityIdentifier("settings_show_next_code_toggle")

            Toggle("Show expiration state", isOn: Binding(
                get: { viewModel.preferences.showExpirationState },
                set: { viewModel.preferences.showExpirationState = $0; viewModel.objectWillChange.send() }
            ))
            .accessibilityIdentifier("settings_show_expiration_toggle")

            Picker("Account name", selection: Binding(
                get: { viewModel.preferences.accountNamePosition },
                set: { viewModel.preferences.accountNamePosition = $0; viewModel.objectWillChange.send() }
            )) {
                ForEach(AccountNamePosition.allCases) { pos in
                    Text(pos.title).tag(pos)
                }
            }
            .accessibilityIdentifier("settings_account_name_position_picker")
        }
    }

    // MARK: Behavior

    private var behaviorSection: some View {
        Section("Behavior") {
            Toggle("Tap to reveal", isOn: Binding(
                get: { viewModel.preferences.isTapToRevealEnabled },
                set: { viewModel.preferences.isTapToRevealEnabled = $0; viewModel.objectWillChange.send() }
            ))
            .accessibilityIdentifier("settings_tap_to_reveal_toggle")

            Stepper("Reveal duration: \(viewModel.preferences.tapToRevealTime)s", value: Binding(
                get: { viewModel.preferences.tapToRevealTime },
                set: { viewModel.preferences.tapToRevealTime = $0 }
            ), in: 5...120, step: 5)

            Toggle("Highlight entry", isOn: Binding(
                get: { viewModel.preferences.isEntryHighlightEnabled },
                set: { viewModel.preferences.isEntryHighlightEnabled = $0; viewModel.objectWillChange.send() }
            ))
            .accessibilityIdentifier("settings_highlight_entry_toggle")

            Toggle("Pause focused entry", isOn: Binding(
                get: { viewModel.preferences.isPauseFocusedEnabled },
                set: { viewModel.preferences.isPauseFocusedEnabled = $0 }
            ))
            .disabled(!viewModel.preferences.isTapToRevealEnabled && !viewModel.preferences.isEntryHighlightEnabled)

            Picker("Copy code on tap", selection: Binding(
                get: { viewModel.preferences.copyBehavior },
                set: { viewModel.preferences.copyBehavior = $0 }
            )) {
                ForEach(CopyBehavior.allCases) { behavior in
                    Text(behavior.title).tag(behavior)
                }
            }
            .accessibilityIdentifier("settings_copy_behavior_picker")

            Toggle("Group multiselect", isOn: Binding(
                get: { viewModel.preferences.isGroupMultiselectEnabled },
                set: { viewModel.preferences.isGroupMultiselectEnabled = $0 }
            ))

            Toggle("Haptic feedback", isOn: Binding(
                get: { viewModel.preferences.isHapticFeedbackEnabled },
                set: { viewModel.preferences.isHapticFeedbackEnabled = $0 }
            ))
        }
    }

    // MARK: Security

    private var securitySection: some View {
        Section("Security") {
            if viewModel.repository.isEncryptionEnabled {
                Button("Change master password") {
                    currentPassword = ""
                    newPassword = ""
                    confirmNewPassword = ""
                    passwordChangeMessage = nil
                    showChangePassword = true
                }
                .accessibilityIdentifier("settings_change_password_button")

                Toggle("Unlock with Face ID / Touch ID", isOn: Binding(
                    get: { viewModel.biometricsEnabled },
                    set: { newValue in
                        try? viewModel.setBiometricsEnabled(newValue)
                    }
                ))
                .accessibilityIdentifier("settings_biometrics_toggle")

                Picker("Auto-lock timeout", selection: Binding(
                    get: { viewModel.preferences.timeout },
                    set: { viewModel.preferences.timeout = $0 }
                )) {
                    Text("Immediately after leaving").tag(0)
                    Text("After 30 seconds").tag(30)
                    Text("After 1 minute").tag(60)
                    Text("After 5 minutes").tag(300)
                    Text("Never (manual lock only)").tag(-1)
                }
                .accessibilityIdentifier("settings_autolock_timeout_picker")

                Button("Lock vault now") {
                    dismiss()
                    viewModel.lock()
                }
                .foregroundColor(.red)
                .accessibilityIdentifier("settings_lock_now_button")
            } else {
                Text("Vault encryption is disabled. Create a new encrypted vault or change password after enabling encryption.")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            Toggle("Hide screen in app switcher & screenshots", isOn: Binding(
                get: { viewModel.preferences.isSecureScreenEnabled },
                set: { viewModel.preferences.isSecureScreenEnabled = $0 }
            ))
            .accessibilityIdentifier("settings_secure_screen_toggle")

            Toggle("Panic trigger setup", isOn: Binding(
                get: { viewModel.preferences.isPanicTriggerEnabled },
                set: { viewModel.preferences.isPanicTriggerEnabled = $0 }
            ))

            Button(role: .destructive) {
                showPanicWipe = true
            } label: {
                Label("Emergency Panic Wipe", systemImage: "trash.fill")
            }
            .accessibilityIdentifier("settings_panic_wipe_button")

            Button {
                showTimeSync = true
            } label: {
                Label("Check Clock Sync", systemImage: "clock.arrow.2.circlepath")
            }
            .accessibilityIdentifier("settings_time_sync_button")
        }
    }

    private var changePasswordSheet: some View {
        NavigationStack {
            Form {
                SecureField("Current password", text: $currentPassword)
                    .accessibilityIdentifier("change_pw_current_field")
                SecureField("New password", text: $newPassword)
                    .accessibilityIdentifier("change_pw_new_field")
                SecureField("Confirm new password", text: $confirmNewPassword)
                    .accessibilityIdentifier("change_pw_confirm_field")
                if let msg = passwordChangeMessage {
                    Text(msg)
                        .font(.footnote)
                        .foregroundColor(.red)
                }
            }
            .navigationTitle("Change Password")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Cancel") { showChangePassword = false }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Save") {
                        guard newPassword == confirmNewPassword else {
                            passwordChangeMessage = "New passwords do not match."
                            return
                        }
                        do {
                            try viewModel.changePassword(currentPassword: currentPassword, newPassword: newPassword)
                            showChangePassword = false
                            viewModel.statusMessage = "Master password updated"
                        } catch {
                            passwordChangeMessage = error.localizedDescription
                        }
                    }
                    .accessibilityIdentifier("change_pw_save_button")
                }
            }
        }
    }

    // MARK: Icon Packs

    private var iconPacksSection: some View {
        Section("Icon Packs") {
            let packs = viewModel.iconPackManager.getIconPacks()
            if packs.isEmpty {
                Text("No icon packs installed")
                    .foregroundColor(.secondary)
            } else {
                ForEach(packs) { pack in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(pack.name)
                                .font(.body.weight(.medium))
                            Text("v\(pack.version) • \(pack.icons.count) icons")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            try? viewModel.iconPackManager.removeIconPack(pack)
                            viewModel.objectWillChange.send()
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            Button {
                showIconImporter = true
            } label: {
                Label("Import icon pack (.zip)", systemImage: "square.and.arrow.down")
            }
            .accessibilityIdentifier("settings_import_icon_pack_button")

            if let err = iconPackError {
                Text(err)
                    .font(.caption)
                    .foregroundColor(.red)
            }
        }
    }

    // MARK: Backups

    private var backupsSection: some View {
        Section("Backups") {
            Toggle("Backup reminder", isOn: Binding(
                get: { viewModel.preferences.isBackupReminderEnabled },
                set: { viewModel.preferences.isBackupReminderEnabled = $0 }
            ))
            .accessibilityIdentifier("settings_backup_reminder_toggle")

            Button {
                showBackups = true
            } label: {
                Label("Local Backups & Versioning", systemImage: "externaldrive.badge.timemachine")
            }
            .accessibilityIdentifier("settings_local_backups_button")

            if let res = viewModel.preferences.builtInBackupResult {
                if res.isSuccessful {
                    Label("Last backup succeeded", systemImage: "checkmark.circle.fill")
                        .foregroundColor(.green)
                        .font(.caption)
                } else {
                    Label("Last backup failed: \(res.error ?? "Unknown")", systemImage: "exclamationmark.triangle.fill")
                        .foregroundColor(.orange)
                        .font(.caption)
                }
            }
        }
    }

    // MARK: Import / Export

    private var importExportSection: some View {
        Section("Import & Export") {
            Button {
                showImport = true
            } label: {
                Label("Import from file", systemImage: "square.and.arrow.down")
            }
            .accessibilityIdentifier("settings_import_file_button")

            Button {
                showExport = true
            } label: {
                Label("Export vault", systemImage: "square.and.arrow.up")
            }
            .accessibilityIdentifier("settings_export_button")

            Button {
                showMigration = true
            } label: {
                Label("Google Authenticator Migration QR", systemImage: "qrcode")
            }
            .accessibilityIdentifier("settings_migration_button")

            Button {
                showStats = true
            } label: {
                Label("Statistics & Security Audit", systemImage: "chart.bar.doc.horizontal")
            }
            .accessibilityIdentifier("settings_stats_audit_button")
        }
    }

    // MARK: Audit Log

    private var auditLogSection: some View {
        Section("Audit Log") {
            let events = viewModel.auditLog.getAllEntries().suffix(5).reversed()
            if events.isEmpty {
                Text("No events logged yet")
                    .foregroundColor(.secondary)
                    .font(.caption)
            } else {
                ForEach(Array(events)) { entry in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(entry.eventType.title)
                            .font(.subheadline)
                        if let ref = entry.reference, !ref.isEmpty {
                            Text(ref)
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }
            }
            Button {
                showAuditLog = true
            } label: {
                Label("View full audit log", systemImage: "clock.arrow.circlepath")
            }
            .accessibilityIdentifier("settings_full_audit_log_button")
        }
    }

    // MARK: About

    private var aboutSection: some View {
        Section("About") {
            Button {
                showAbout = true
            } label: {
                HStack {
                    Label("About Aegis Authenticator", systemImage: "info.circle")
                    Spacer()
                    Text("v1.0.0")
                        .foregroundColor(.secondary)
                }
            }
            .accessibilityIdentifier("settings_about_button")

            Button {
                showChangelog = true
            } label: {
                Label("Changelog & Licenses", systemImage: "doc.text")
            }
            .accessibilityIdentifier("settings_changelog_button")
        }
    }
}
