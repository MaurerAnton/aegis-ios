// SPDX-License-Identifier: GPL-3.0-only
//
// ChangelogAndLicensesView.swift
// AegisApp
//
// Changelog, Time Sync check, and Open-Source Licenses view matching Aegis
// `ChangelogDialog.java`, `LicensesActivity.java`, and `dialog_time_sync.xml`.

import SwiftUI
import AegisCore

struct ChangelogAndLicensesView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var selectedTab = 0

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("Section", selection: $selectedTab) {
                    Text("Changelog").tag(0)
                    Text("Licenses").tag(1)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)

                if selectedTab == 0 {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 16) {
                            changelogCard(
                                version: "1.0.0 — Native iOS Release",
                                items: [
                                    "Byte-compatible Aegis encrypted vault cryptography (AES-256-GCM + pure-Swift RFC 7914 scrypt).",
                                    "Full OTP engine support: TOTP (RFC 6238), HOTP (RFC 4226), Steam Guard, Yandex OTP, and Mobile-OTP (mOTP).",
                                    "Biometric unlock via Face ID / Touch ID using Keychain-backed BiometricSlot.",
                                    "All 19 Aegis backup importers including Google Authenticator SQLite & migration protobuf, andOTP, 2FAS v1-v4, FreeOTP v1/v2, Bitwarden, Proton (Argon2id), Stratum (Argon2id/PBKDF2/SQLite), Authy, Battle.net, Steam Guard, TOTP Authenticator, Authenticator Plus, Duo, WinAuth, Microsoft Authenticator, and Ente Auth.",
                                    "Full export suite: encrypted/plaintext Aegis JSON, otpauth URI list, HTML QR report, and Google Authenticator migration QR.",
                                    "Icon pack manager with path-traversal hardening, built-in issuer icon catalog, groups, sorting, search, versioned local backups, and audit log."
                                ]
                            )
                        }
                        .padding(16)
                    }
                } else {
                    List(OSSLibraryCatalog.entries) { lib in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(lib.name)
                                .font(.headline)
                            Text(lib.license)
                                .font(.caption.weight(.semibold))
                                .foregroundColor(AegisTheme.gold)
                            Text(lib.descriptionText)
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .navigationTitle("Changelog & Licenses")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("changelog_done_button")
                }
            }
        }
    }

    private func changelogCard(version: String, items: [String]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(version)
                .font(.headline)
                .foregroundColor(AegisTheme.navy)
            ForEach(items, id: \.self) { item in
                HStack(alignment: .top, spacing: 8) {
                    Text("•")
                        .foregroundColor(AegisTheme.gold)
                        .font(.subheadline.weight(.bold))
                    Text(item)
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(.secondarySystemGroupedBackground)))
    }
}

struct OSSLibraryEntry: Identifiable {
    let id: String
    let name: String
    let license: String
    let descriptionText: String
}

enum OSSLibraryCatalog {
    static let entries: [OSSLibraryEntry] = [
        OSSLibraryEntry(
            id: "aegis",
            name: "Aegis Authenticator (Upstream)",
            license: "GPL-3.0-only",
            descriptionText: "Copyright (c) Beem Development — https://github.com/beemdevelopment/Aegis (commit d5b5246)."
        ),
        OSSLibraryEntry(
            id: "bouncycastle",
            name: "Bouncy Castle SCrypt / Salsa20",
            license: "MIT License",
            descriptionText: "SCrypt and Salsa20 engine reference implementation shipped with Aegis."
        ),
        OSSLibraryEntry(
            id: "cryptokit",
            name: "Apple CryptoKit & CommonCrypto",
            license: "Apple System Framework",
            descriptionText: "AES-256-GCM, SHA-1/256/512, HMAC, MD5, PBKDF2, and AES-CBC/ECB primitives provided by iOS."
        ),
        OSSLibraryEntry(
            id: "localauth",
            name: "Apple LocalAuthentication & Security",
            license: "Apple System Framework",
            descriptionText: "Face ID / Touch ID authentication and Keychain storage for biometric vault unlock."
        ),
        OSSLibraryEntry(
            id: "avfoundation",
            name: "Apple AVFoundation & CoreImage",
            license: "Apple System Framework",
            descriptionText: "Camera QR capture and CoreImage QR generation / detection."
        ),
        OSSLibraryEntry(
            id: "sqlite3",
            name: "SQLite3",
            license: "Public Domain",
            descriptionText: "Read-only parsing of Google Authenticator, Microsoft Authenticator, and Stratum internal databases."
        )
    ]
}

struct TimeSyncCheckView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var result: TimeSyncMonitor.SyncCheckResult? = nil

    var body: some View {
        NavigationStack {
            Form {
                Section("Device Clock Check") {
                    Text("TOTP codes rely on accurate system time. Use this check to verify your device clock has not jumped while running.")
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }

                Section {
                    Button {
                        let monitor = TimeSyncMonitor()
                        result = monitor.evaluate()
                    } label: {
                        Label("Run Clock Stability Check", systemImage: "clock.arrow.2.circlepath")
                    }
                    .accessibilityIdentifier("time_sync_run_button")
                }

                if let res = result {
                    Section("Result") {
                        HStack {
                            Image(systemName: res.driftWarning ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                                .foregroundColor(res.driftWarning ? .orange : .green)
                            Text(res.message)
                                .font(.subheadline)
                        }
                        Text("System time: \(res.systemTime.formatted(date: .abbreviated, time: .standard))")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
            }
            .navigationTitle("Check Time Sync")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
