// SPDX-License-Identifier: GPL-3.0-only
//
// BackupsView.swift & AboutView.swift
// AegisApp
//
// Local backups & versioning management + About / GPLv3 license screen.

import SwiftUI
import AegisCore

struct BackupsView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var backupDirectory: URL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("AegisBackups", isDirectory: true)
    @State private var backupsList: [URL] = []
    @State private var statusMessage: String? = nil

    var body: some View {
        NavigationStack {
            Form {
                Section("Versioned Backup Location") {
                    Text(backupDirectory.path)
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                    Stepper("Keep last \(viewModel.preferences.backupsVersionCount == -1 ? 999 : viewModel.preferences.backupsVersionCount) backups",
                            value: Binding(
                                get: { viewModel.preferences.backupsVersionCount },
                                set: { viewModel.preferences.backupsVersionCount = $0 }
                            ),
                            in: 1...50)
                }

                Section {
                    Button {
                        runBackupNow()
                    } label: {
                        Label("Create Backup Now", systemImage: "externaldrive.fill.badge.plus")
                            .font(.headline)
                    }
                    .accessibilityIdentifier("backups_create_now_button")
                }

                if let msg = statusMessage {
                    Section {
                        Text(msg)
                            .font(.subheadline)
                            .foregroundColor(.green)
                            .accessibilityIdentifier("backups_status_label")
                    }
                }

                Section("Existing Backups (\(backupsList.count))") {
                    if backupsList.isEmpty {
                        Text("No backups created yet")
                            .foregroundColor(.secondary)
                    } else {
                        ForEach(backupsList, id: \.self) { url in
                            HStack {
                                Image(systemName: "doc.badge.gearshape")
                                    .foregroundColor(AegisTheme.gold)
                                Text(url.lastPathComponent)
                                    .font(.caption.monospaced())
                            }
                        }
                    }
                }
            }
            .navigationTitle("Local Backups")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("backups_done_button")
                }
            }
            .onAppear { refreshList() }
        }
    }

    private func refreshList() {
        backupsList = viewModel.backupManager.listBackups(in: backupDirectory)
    }

    private func runBackupNow() {
        do {
            let url = try viewModel.runBackup(directory: backupDirectory)
            statusMessage = "Backup saved: \(url.lastPathComponent)"
            refreshList()
        } catch {
            statusMessage = "Backup failed: \(error.localizedDescription)"
        }
    }
}

struct AboutView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 24, style: .continuous)
                            .fill(AegisTheme.navy)
                            .frame(width: 100, height: 100)
                        Image(systemName: "shield.lefthalf.filled")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 54, height: 54)
                            .foregroundColor(AegisTheme.gold)
                    }
                    .padding(.top, 16)

                    Text("Aegis Authenticator")
                        .font(.title2.bold())
                        .accessibilityIdentifier("about_app_title")

                    Text("Version 1.0.0 (iOS)")
                        .font(.subheadline)
                        .foregroundColor(.secondary)

                    VStack(alignment: .leading, spacing: 10) {
                        Text("About")
                            .font(.headline)
                        Text("Aegis Authenticator is a secure, open-source 2FA authenticator for iOS, faithfully ported from beemdevelopment/Aegis (Android). Supports TOTP (RFC 6238), HOTP (RFC 4226), Steam Guard, Yandex OTP, Mobile-OTP (mOTP), byte-compatible encrypted Aegis JSON vaults (AES-256-GCM + RFC 7914 scrypt), icon packs, groups, backups, and 19 backup import formats.")
                            .font(.body)
                            .foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))

                    VStack(alignment: .leading, spacing: 10) {
                        Text("GNU General Public License v3.0")
                            .font(.headline)
                        Text("This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.\n\nThis program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))

                    VStack(alignment: .leading, spacing: 10) {
                        Text("Upstream Attribution")
                            .font(.headline)
                        Text("Based on Aegis Authenticator (beemdevelopment/Aegis), Copyright (c) Beem Development, licensed under GPL-3.0-only. Upstream commit d5b5246.")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 28)
            }
            .navigationTitle("About")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("about_done_button")
                }
            }
        }
    }
}
