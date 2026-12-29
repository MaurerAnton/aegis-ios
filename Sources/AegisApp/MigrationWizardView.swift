// SPDX-License-Identifier: GPL-3.0-only
//
// MigrationWizardView.swift
// AegisApp
//
// Google Authenticator multi-QR migration wizard (export paginated QR codes)
// and vault restore from encrypted backup onboarding view.

import SwiftUI
import AegisCore

struct MigrationWizardView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var pages: [MigrationBatchPager.PairPage] = []
    @State private var currentPageIndex: Int = 0

    private var currentPage: MigrationBatchPager.PairPage? {
        guard currentPageIndex < pages.count else { return nil }
        return pages[currentPageIndex]
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 18) {
                if pages.isEmpty {
                    VStack(spacing: 14) {
                        Image(systemName: "qrcode")
                            .font(.system(size: 54))
                            .foregroundColor(.secondary)
                        Text("No entries to migrate")
                            .font(.headline)
                        Text("Add at least one TOTP or HOTP entry with 6 or 8 digits to export a Google Authenticator migration QR sequence.")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 28)
                    }
                    Spacer()
                } else if let page = currentPage {
                    HStack {
                        Text(page.label)
                            .font(.subheadline.weight(.semibold))
                            .accessibilityIdentifier("migration_page_label")
                        Spacer()
                        Text("\(page.export.entries.count) token(s)")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    .padding(.horizontal, 24)
                    .padding(.top, 8)

                    if let uri = try? page.export.getUri(),
                       let qr = QRCodeGenerator.makeUIImage(from: uri.absoluteString, scale: 12) {
                        Image(uiImage: qr)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 270, height: 270)
                            .padding(12)
                            .background(Color.white)
                            .clipShape(RoundedRectangle(cornerRadius: 16))
                            .shadow(radius: 8)
                            .accessibilityIdentifier("migration_qr_image")
                    }

                    HStack(spacing: 20) {
                        Button {
                            if currentPageIndex > 0 { currentPageIndex -= 1 }
                        } label: {
                            Label("Previous", systemImage: "chevron.left")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                        }
                        .buttonStyle(.bordered)
                        .disabled(currentPageIndex == 0)
                        .accessibilityIdentifier("migration_prev_button")

                        Button {
                            if currentPageIndex + 1 < pages.count { currentPageIndex += 1 }
                        } label: {
                            Label("Next", systemImage: "chevron.right")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(AegisTheme.navy)
                        .disabled(currentPageIndex + 1 >= pages.count)
                        .accessibilityIdentifier("migration_next_button")
                    }
                    .padding(.horizontal, 24)

                    Spacer()
                }
            }
            .navigationTitle("Google Auth Migration")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("migration_done_button")
                }
            }
            .onAppear {
                pages = MigrationBatchPager.buildPages(entries: viewModel.entries)
            }
        }
    }
}

struct PanicWipeView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var confirmText: String = ""
    @State private var wiped: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Emergency Panic Wipe") {
                    Text("This permanently erases your encrypted vault file, local backups, biometric Keychain keys, and audit log. This action cannot be undone.")
                        .font(.subheadline)
                        .foregroundColor(.red)
                }

                Section("Confirmation") {
                    TextField("Type WIPE to confirm", text: $confirmText)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("panic_confirm_field")
                    Button(role: .destructive) {
                        PanicTriggerService.executeWipe(baseDirectory: viewModel.baseDirectory)
                        viewModel.lock()
                        wiped = true
                        dismiss()
                    } label: {
                        Label("Execute Panic Wipe", systemImage: "trash.fill")
                            .font(.headline)
                    }
                    .disabled(confirmText.uppercased() != "WIPE")
                    .accessibilityIdentifier("panic_execute_button")
                }
            }
            .navigationTitle("Panic Trigger")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}
