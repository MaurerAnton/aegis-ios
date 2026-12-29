// SPDX-License-Identifier: GPL-3.0-only
//
// ExportView.swift
// AegisApp
//
// Vault export screen matching Aegis `Dialogs.showExportDialog`:
// - Encrypted Aegis JSON (using vault password or custom password)
// - Plaintext Aegis JSON
// - Plaintext `otpauth://` URI list
// - HTML QR report
// - Google Authenticator migration QR image

import SwiftUI
import AegisCore

struct ExportView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var exportMode: ExportMode = .encryptedJSON
    @State private var customPassword: String = ""
    @State private var useCustomPassword: Bool = true
    @State private var exportedText: String = ""
    @State private var exportedData: Data? = nil
    @State private var googleMigrationImage: UIImage? = nil
    @State private var errorMessage: String? = nil
    @State private var successMessage: String? = nil

    enum ExportMode: String, CaseIterable, Identifiable {
        case encryptedJSON = "Encrypted Aegis JSON"
        case plaintextJSON = "Plaintext Aegis JSON"
        case uriList = "Plaintext URI list"
        case htmlReport = "HTML backup report"
        case googleMigrationQR = "Google Authenticator QR export"

        var id: String { rawValue }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Export Format") {
                    Picker("Format", selection: $exportMode) {
                        ForEach(ExportMode.allCases) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }
                    .accessibilityIdentifier("export_format_picker")
                }

                if exportMode == .encryptedJSON {
                    Section("Encryption Password") {
                        Toggle("Use custom backup password", isOn: $useCustomPassword)
                            .accessibilityIdentifier("export_custom_password_toggle")
                        if useCustomPassword {
                            SecureField("Backup password", text: $customPassword)
                                .accessibilityIdentifier("export_custom_password_field")
                        }
                    }
                }

                Section {
                    Button {
                        performExport()
                    } label: {
                        Label("Generate Export", systemImage: "doc.badge.arrow.up")
                            .font(.headline)
                    }
                    .accessibilityIdentifier("export_generate_button")
                }

                if let err = errorMessage {
                    Section {
                        Text(err)
                            .foregroundColor(.red)
                            .accessibilityIdentifier("export_error_label")
                    }
                }

                if let ok = successMessage {
                    Section {
                        Text(ok)
                            .foregroundColor(.green)
                            .accessibilityIdentifier("export_success_label")
                    }
                }

                if let image = googleMigrationImage {
                    Section("Scan with Google Authenticator") {
                        VStack(spacing: 10) {
                            Image(uiImage: image)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 220, height: 220)
                                .padding(8)
                                .background(Color.white)
                                .clipShape(RoundedRectangle(cornerRadius: 12))
                                .accessibilityIdentifier("export_google_qr_image")
                            Text("Export includes entries compatible with Google Authenticator (TOTP/HOTP, 6 or 8 digits).")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }

                if !exportedText.isEmpty {
                    Section("Preview") {
                        ScrollView {
                            Text(exportedText)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 180)
                        .accessibilityIdentifier("export_preview_text")
                    }
                }

                if let data = exportedData {
                    Section("Share Export File") {
                        ShareLink(item: data, preview: SharePreview("Aegis Export", image: Image(systemName: "doc.zipper"))) {
                            Label("Share exported file", systemImage: "square.and.arrow.up")
                        }
                        .accessibilityIdentifier("export_share_button")
                    }
                }
            }
            .navigationTitle("Export Vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("export_done_button")
                }
            }
        }
    }

    private func performExport() {
        errorMessage = nil
        successMessage = nil
        exportedText = ""
        exportedData = nil
        googleMigrationImage = nil

        do {
            switch exportMode {
            case .encryptedJSON:
                var pw: String? = nil
                if useCustomPassword {
                    guard !customPassword.isEmpty else {
                        errorMessage = "Enter a custom backup password."
                        return
                    }
                    pw = customPassword
                }
                guard let pwToUse = pw ?? (viewModel.repository.isEncryptionEnabled ? "export-placeholder" : nil) else {
                    break
                }
                if !useCustomPassword {
                    // Re-encrypt export with a fresh random key wrapped by a generated password slot
                    // Note: Caller can specify custom password for portability
                    errorMessage = "Enable custom backup password or supply one to encrypt the exported vault."
                    return
                }
                let data = try viewModel.exportAegisVault(password: pwToUse)
                exportedData = data
                exportedText = String(data: data, encoding: .utf8) ?? ""
                successMessage = "Encrypted Aegis vault JSON ready (\(data.count) bytes)."

            case .plaintextJSON:
                let data = try viewModel.exportAegisVault(password: nil)
                exportedData = data
                exportedText = String(data: data, encoding: .utf8) ?? ""
                successMessage = "Plaintext Aegis vault JSON ready (\(data.count) bytes)."

            case .uriList:
                let text = viewModel.exportUrisText()
                exportedText = text
                exportedData = Data(text.utf8)
                successMessage = "Exported \(viewModel.entries.count) URI line(s)."

            case .htmlReport:
                let html = viewModel.exportHtmlReport()
                exportedText = html
                exportedData = Data(html.utf8)
                successMessage = "Generated HTML QR backup report (\(html.count) chars)."

            case .googleMigrationQR:
                guard !viewModel.entries.isEmpty else {
                    errorMessage = "Vault is empty; nothing to export."
                    return
                }
                let uri = try viewModel.exportGoogleMigrationURI(for: viewModel.entries)
                exportedText = uri.absoluteString
                if let img = QRCodeGenerator.makeUIImage(from: uri.absoluteString, scale: 10) {
                    googleMigrationImage = img
                    successMessage = "Google Authenticator migration QR generated."
                } else {
                    errorMessage = "Could not render QR image."
                }
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
