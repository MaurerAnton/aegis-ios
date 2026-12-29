// SPDX-License-Identifier: GPL-3.0-only
//
// ImportFileView.swift
// AegisApp
//
// Backup import screen matching Aegis `ImportEntriesActivity`:
// - Pick file from Files/UIDocumentPicker or paste raw text/URI
// - Supports all 19 Aegis importers with automatic format detection & password prompt

import SwiftUI
import UniformTypeIdentifiers
import AegisCore

struct ImportFileView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var showFilePicker = false
    @State private var selectedData: Data? = nil
    @State private var selectedFileName: String = ""
    @State private var password: String = ""
    @State private var needsPassword: Bool = false
    @State private var detectedImporterName: String = ""
    @State private var pastedURIText: String = ""
    @State private var importedEntries: [VaultEntry] = []
    @State private var importErrors: [String] = []
    @State private var statusMessage: String? = nil
    @State private var didImport = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Select Backup File") {
                    Button {
                        showFilePicker = true
                    } label: {
                        Label("Choose file from Files", systemImage: "folder")
                    }
                    .accessibilityIdentifier("import_choose_file_button")

                    if !selectedFileName.isEmpty {
                        HStack {
                            Image(systemName: "doc.fill")
                                .foregroundColor(AegisTheme.gold)
                            Text(selectedFileName)
                                .font(.subheadline)
                            Spacer()
                            if !detectedImporterName.isEmpty {
                                Text(detectedImporterName)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                    }
                }

                Section("Or Paste URI / Backup Text") {
                    TextField("otpauth://... or otpauth-migration://...", text: $pastedURIText, axis: .vertical)
                        .lineLimit(2...5)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("import_paste_uri_field")
                    Button {
                        importTextDirectly()
                    } label: {
                        Label("Import from pasted text", systemImage: "doc.on.clipboard")
                    }
                    .disabled(pastedURIText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .accessibilityIdentifier("import_paste_button")
                }

                if needsPassword {
                    Section("Backup Password") {
                        SecureField("Enter backup password", text: $password)
                            .accessibilityIdentifier("import_password_field")
                        Button {
                            decryptAndPreview()
                        } label: {
                            Label("Decrypt & Preview", systemImage: "lock.open")
                                .font(.headline)
                        }
                        .accessibilityIdentifier("import_decrypt_button")
                    }
                } else if selectedData != nil && importedEntries.isEmpty && !didImport {
                    Section {
                        Button {
                            decryptAndPreview()
                        } label: {
                            Label("Preview Entries", systemImage: "eye")
                                .font(.headline)
                        }
                        .accessibilityIdentifier("import_preview_button")
                    }
                }

                if let msg = statusMessage {
                    Section {
                        Text(msg)
                            .font(.subheadline)
                            .foregroundColor(msg.lowercased().contains("error") || msg.lowercased().contains("fail") ? .red : .primary)
                            .accessibilityIdentifier("import_status_label")
                    }
                }

                if !importedEntries.isEmpty {
                    Section("Entries Found (\(importedEntries.count))") {
                        ForEach(importedEntries.prefix(20)) { entry in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.issuer.isEmpty ? entry.name : entry.issuer)
                                        .font(.subheadline.weight(.medium))
                                    Text("\(entry.name) • \(entry.info.displayType) • \(entry.info.digits) digits")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                }
                                Spacer()
                                Text((try? entry.info.getOtp()) ?? "")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                            }
                        }
                        if importedEntries.count > 20 {
                            Text("+ \(importedEntries.count - 20) more entries")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }

                    Section {
                        Button {
                            commitImport()
                        } label: {
                            Label("Import \(importedEntries.count) Entries into Vault", systemImage: "square.and.arrow.down.fill")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                        }
                        .accessibilityIdentifier("import_confirm_button")
                    }
                }

                if !importErrors.isEmpty {
                    Section("Warnings (\(importErrors.count))") {
                        ForEach(importErrors.prefix(5), id: \.self) { err in
                            Text(err)
                                .font(.caption)
                                .foregroundColor(.orange)
                        }
                    }
                }
            }
            .navigationTitle("Import Backup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("import_done_button")
                }
            }
            .fileImporter(
                isPresented: $showFilePicker,
                allowedContentTypes: [.item, .json, .plainText, .zip, .data],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    guard let url = urls.first else { return }
                    let secured = url.startAccessingSecurityScopedResource()
                    defer { if secured { url.stopAccessingSecurityScopedResource() } }
                    do {
                        let data = try Data(contentsOf: url)
                        selectedData = data
                        selectedFileName = url.lastPathComponent
                        password = ""
                        importedEntries = []
                        importErrors = []
                        didImport = false
                        statusMessage = nil

                        if let (importer, state) = ImporterCatalog.autoDetect(data: data, fileName: url.lastPathComponent) {
                            detectedImporterName = importer.name
                            needsPassword = state.isEncrypted
                            if !state.isEncrypted {
                                loadPreview(from: state)
                            } else {
                                statusMessage = "\(importer.name) backup is encrypted. Enter password to decrypt."
                            }
                        } else {
                            detectedImporterName = ""
                            needsPassword = false
                            statusMessage = "Error: Unrecognized backup file format."
                        }
                    } catch {
                        statusMessage = "Error reading file: \(error.localizedDescription)"
                    }
                case .failure(let err):
                    statusMessage = "Error: \(err.localizedDescription)"
                }
            }
        }
    }

    private func decryptAndPreview() {
        guard let data = selectedData else { return }
        guard let (importer, state) = ImporterCatalog.autoDetect(data: data, fileName: selectedFileName) else {
            statusMessage = "Error: Unrecognized backup file format."
            return
        }
        do {
            let ready: DatabaseImporterState
            if state.isEncrypted {
                guard !password.isEmpty else {
                    statusMessage = "Error: Enter the backup password."
                    return
                }
                ready = try state.decrypt(password: password)
            } else {
                ready = state
            }
            loadPreview(from: ready)
            statusMessage = "Found \(importedEntries.count) entry(ies) in \(importer.name) backup."
        } catch {
            statusMessage = "Error decrypting backup: \(error.localizedDescription)"
        }
    }

    private func loadPreview(from state: DatabaseImporterState) {
        do {
            let result = try state.convert()
            importedEntries = result.entries.values
            importErrors = result.errors.map { $0.localizedDescription }
        } catch {
            statusMessage = "Error: \(error.localizedDescription)"
        }
    }

    private func importTextDirectly() {
        let raw = pastedURIText.trimmingCharacters(in: .whitespacesAndNewlines)
        let data = Data(raw.utf8)
        selectedData = data
        selectedFileName = "pasted.txt"
        needsPassword = false
        if let (importer, state) = ImporterCatalog.autoDetect(data: data, fileName: "pasted.txt") {
            detectedImporterName = importer.name
            loadPreview(from: state)
            statusMessage = "Parsed \(importedEntries.count) entry(ies)."
        } else {
            statusMessage = "Error: Could not parse pasted URI(s)."
        }
    }

    private func commitImport() {
        guard let data = selectedData else { return }
        do {
            let outcome = try viewModel.importEntries(
                from: data,
                fileName: selectedFileName,
                password: needsPassword ? password : nil,
                replaceExisting: false
            )
            statusMessage = "Imported \(outcome.imported) entries successfully."
            importedEntries = []
            didImport = true
            viewModel.statusMessage = "Imported \(outcome.imported) entries"
        } catch {
            statusMessage = "Error importing: \(error.localizedDescription)"
        }
    }
}
