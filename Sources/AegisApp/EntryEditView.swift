// SPDX-License-Identifier: GPL-3.0-only
//
// EntryEditView.swift
// AegisApp
//
// Add / Edit vault entry matching Aegis `EditEntryActivity`:
// - OTP types: TOTP, HOTP, Steam, Yandex, mOTP
// - Algorithm (SHA1, SHA256, SHA512, MD5 for mOTP), digits (5-10), period/counter/PIN
// - Secret input (Base32 for TOTP/HOTP/Steam/Yandex, Hex for mOTP)
// - Issuer, account name, note, groups, icon picker, favorite toggle

import SwiftUI
import PhotosUI
import AegisCore

struct EntryEditView: View {
    @ObservedObject var viewModel: VaultViewModel
    let existingEntry: VaultEntry?

    @Environment(\.dismiss) private var dismiss

    @State private var otpType: String = "totp"
    @State private var issuer: String = ""
    @State private var name: String = ""
    @State private var secretInput: String = ""
    @State private var algorithm: String = "SHA1"
    @State private var digits: Int = 6
    @State private var period: Int = 30
    @State private var counter: Int64 = 0
    @State private var pin: String = ""
    @State private var note: String = ""
    @State private var isFavorite: Bool = false
    @State private var selectedGroups: Set<UUID> = []
    @State private var selectedIconData: Data? = nil
    @State private var selectedIconMime: String? = nil
    @State private var showIconPicker = false
    @State private var iconPickerItem: PhotosPickerItem? = nil
    @State private var validationError: String? = nil

    private let otpTypes: [(id: String, label: String)] = [
        ("totp", "TOTP"),
        ("hotp", "HOTP"),
        ("steam", "Steam"),
        ("yandex", "Yandex"),
        ("motp", "mOTP")
    ]

    private let algorithms = ["SHA1", "SHA256", "SHA512", "MD5"]

    var body: some View {
        NavigationStack {
            Form {
                if existingEntry == nil {
                    Section {
                        HStack(spacing: 12) {
                            Image(systemName: "qrcode.viewfinder")
                                .foregroundColor(AegisTheme.gold)
                            Text("Tip: You can scan a QR code from the main vault screen to auto-fill these fields.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }

                Section("Token Type") {
                    Picker("Type", selection: $otpType) {
                        ForEach(otpTypes, id: \.id) { item in
                            Text(item.label).tag(item.id)
                        }
                    }
                    .pickerStyle(.segmented)
                    .accessibilityIdentifier("edit_entry_type_picker")
                    .onChange(of: otpType) { newType in
                        applyTypeDefaults(newType)
                    }
                }

                Section("Account") {
                    TextField("Issuer (e.g. GitHub)", text: $issuer)
                        .accessibilityIdentifier("edit_entry_issuer_field")
                    TextField("Account name or email", text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("edit_entry_name_field")
                }

                Section("Secret") {
                    TextField(otpType == "motp" ? "Secret (hex-encoded)" : "Secret (Base32)", text: $secretInput)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                        .accessibilityIdentifier("edit_entry_secret_field")
                }

                Section("Algorithm & Parameters") {
                    Picker("Algorithm", selection: $algorithm) {
                        ForEach(algorithmsForType, id: \.self) { algo in
                            Text(algo).tag(algo)
                        }
                    }
                    .accessibilityIdentifier("edit_entry_algo_picker")

                    Stepper("Digits: \(digits)", value: $digits, in: 5...10)
                        .accessibilityIdentifier("edit_entry_digits_stepper")

                    if otpType == "totp" || otpType == "steam" || otpType == "yandex" {
                        Stepper("Period: \(period)s", value: $period, in: 5...120, step: 5)
                            .accessibilityIdentifier("edit_entry_period_stepper")
                    }
                    if otpType == "hotp" {
                        HStack {
                            Text("Counter")
                            Spacer()
                            TextField("0", value: $counter, format: .number)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                                .frame(width: 100)
                                .accessibilityIdentifier("edit_entry_counter_field")
                        }
                    }
                    if otpType == "yandex" || otpType == "motp" {
                        TextField("PIN", text: $pin)
                            .keyboardType(.numberPad)
                            .accessibilityIdentifier("edit_entry_pin_field")
                    }
                }

                Section("Icon") {
                    Button {
                        showIconPicker = true
                    } label: {
                        Label("Choose icon", systemImage: "photo.circle")
                    }
                    .accessibilityIdentifier("edit_entry_icon_button")
                }

                Section("Notes & Groups") {
                    TextField("Note", text: $note, axis: .vertical)
                        .lineLimit(2...5)
                        .accessibilityIdentifier("edit_entry_note_field")

                    Toggle("Favorite", isOn: $isFavorite)
                        .accessibilityIdentifier("edit_entry_favorite_toggle")

                    if !viewModel.groups.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Groups")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            ForEach(viewModel.groups) { group in
                                Button {
                                    if selectedGroups.contains(group.id) {
                                        selectedGroups.remove(group.id)
                                    } else {
                                        selectedGroups.insert(group.id)
                                    }
                                } label: {
                                    HStack {
                                        Image(systemName: selectedGroups.contains(group.id) ? "checkmark.circle.fill" : "circle")
                                            .foregroundColor(AegisTheme.gold)
                                        Text(group.name)
                                        Spacer()
                                    }
                                }
                                .buttonStyle(.plain)
                                .accessibilityIdentifier("edit_entry_group_\(group.name)")
                            }
                        }
                    }
                }

                if let error = validationError {
                    Section {
                        Text(error)
                            .foregroundColor(.red)
                            .font(.footnote)
                            .accessibilityIdentifier("edit_entry_error_label")
                    }
                }
            }
            .navigationTitle(existingEntry == nil ? "Add Entry" : "Edit Entry")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Cancel") { dismiss() }
                        .accessibilityIdentifier("edit_entry_cancel_button")
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Save") { saveEntry() }
                        .font(.headline)
                        .accessibilityIdentifier("edit_entry_save_button")
                }
            }
            .onAppear { loadExistingIfNeeded() }
            .sheet(isPresented: $showIconPicker) {
                IconPickerView(issuer: issuer) { chosen in
                    if let chosen = chosen {
                        selectedIconData = chosen.bytes
                        selectedIconMime = chosen.type.mimeType
                    } else {
                        selectedIconData = nil
                        selectedIconMime = nil
                    }
                }
            }
        }
    }

    private var algorithmsForType: [String] {
        if otpType == "motp" {
            return ["MD5"]
        }
        return ["SHA1", "SHA256", "SHA512"]
    }

    private func applyTypeDefaults(_ type: String) {
        switch type {
        case "totp":
            algorithm = "SHA1"; digits = 6; period = 30
        case "hotp":
            algorithm = "SHA1"; digits = 6
        case "steam":
            algorithm = "SHA1"; digits = 5; period = 30
        case "yandex":
            algorithm = "SHA256"; digits = 8; period = 30
        case "motp":
            algorithm = "MD5"; digits = 6; period = 10
        default:
            break
        }
    }

    private func loadExistingIfNeeded() {
        guard let entry = existingEntry else { return }
        otpType = entry.info.typeId
        issuer = entry.issuer
        name = entry.name
        algorithm = entry.info.algorithm
        digits = entry.info.digits
        note = entry.note
        isFavorite = entry.isFavorite
        selectedGroups = entry.groups
        if entry.info is MotpInfo {
            secretInput = Hex.encode(entry.info.secret)
        } else {
            secretInput = Base32.encode(entry.info.secret)
        }
        if let totp = entry.info as? TotpInfo {
            period = totp.period
        }
        if let hotp = entry.info as? HotpInfo {
            counter = hotp.counter
        }
        if let yandex = entry.info as? YandexInfo {
            pin = yandex.pin ?? ""
        }
        if let motp = entry.info as? MotpInfo {
            pin = motp.pin ?? ""
        }
    }

    private func saveEntry() {
        validationError = nil
        let trimmedSecret = secretInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSecret.isEmpty else {
            validationError = "Secret is required."
            return
        }
        do {
            let secretData: Data
            if otpType == "motp" {
                secretData = try Hex.decode(trimmedSecret)
            } else {
                secretData = try GoogleAuthInfo.parseSecret(trimmedSecret)
            }
            guard !secretData.isEmpty else {
                validationError = "Secret is empty."
                return
            }

            let info: OtpInfo
            switch otpType {
            case "totp":
                info = try TotpInfo(secret: secretData, algorithm: algorithm, digits: digits, period: period)
            case "hotp":
                info = try HotpInfo(secret: secretData, algorithm: algorithm, digits: digits, counter: counter)
            case "steam":
                info = try SteamInfo(secret: secretData, algorithm: algorithm, digits: digits, period: period)
            case "yandex":
                info = try YandexInfo(secret: secretData, pin: pin.isEmpty ? nil : pin)
            case "motp":
                info = try MotpInfo(secret: secretData, pin: pin.isEmpty ? nil : pin)
            default:
                info = try TotpInfo(secret: secretData)
            }

            let trimmedIssuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)

            if let existing = existingEntry {
                existing.issuer = trimmedIssuer
                existing.name = trimmedName
                existing.info = info
                existing.note = note
                existing.isFavorite = isFavorite
                existing.groups = selectedGroups
                if let data = selectedIconData {
                    let iconType = IconType.fromMimeType(selectedIconMime ?? "image/png")
                    existing.icon = VaultEntryIcon(bytes: data, type: iconType == .invalid ? .png : iconType)
                }
                viewModel.updateEntry(existing)
            } else {
                let created = viewModel.addEntry(
                    issuer: trimmedIssuer,
                    name: trimmedName,
                    info: info,
                    note: note,
                    groupIDs: selectedGroups
                )
                if let data = selectedIconData {
                    let iconType = IconType.fromMimeType(selectedIconMime ?? "image/png")
                    created.icon = VaultEntryIcon(bytes: data, type: iconType == .invalid ? .png : iconType)
                    viewModel.updateEntry(created)
                }
            }
            dismiss()
        } catch {
            validationError = "Invalid OTP parameters: \(error.localizedDescription)"
        }
    }
}
