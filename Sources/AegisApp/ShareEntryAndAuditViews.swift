// SPDX-License-Identifier: GPL-3.0-only
//
// ShareEntryAndAuditViews.swift
// AegisApp
//
// Share Entry QR/URI modal (matching `TransferEntriesActivity` / `ShareEntryActivity`)
// and full Audit Log viewer (matching `fragment_audit_log.xml`).

import SwiftUI
import AegisCore

struct ShareEntryView: View {
    let entry: VaultEntry
    @Environment(\.dismiss) private var dismiss

    private var payload: TransferPayload? {
        try? TransferPayload(entry: entry)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    if let payload = payload {
                        if let qr = payload.qrImage(size: 280) {
                            Image(uiImage: qr)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 240, height: 240)
                                .padding(12)
                                .background(Color.white)
                                .clipShape(RoundedRectangle(cornerRadius: 14))
                                .shadow(radius: 6)
                                .accessibilityIdentifier("share_entry_qr")
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text("OTPAUTH URI")
                                .font(.caption.weight(.semibold))
                                .foregroundColor(.secondary)
                            Text(payload.otpauthURI.absoluteString)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .padding(12)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 10).fill(Color(.secondarySystemGroupedBackground)))
                                .accessibilityIdentifier("share_entry_uri_text")
                        }
                        .padding(.horizontal, 20)

                        ShareLink(item: payload.otpauthURI) {
                            Label("Share URI", systemImage: "square.and.arrow.up")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                                .background(AegisTheme.navy)
                                .foregroundColor(.white)
                                .clipShape(RoundedRectangle(cornerRadius: 12))
                        }
                        .padding(.horizontal, 20)
                        .accessibilityIdentifier("share_entry_sharelink")
                    } else {
                        Text("Unable to generate transfer payload for this entry.")
                            .foregroundColor(.secondary)
                    }
                }
                .padding(.vertical, 20)
            }
            .navigationTitle("Share Token")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("share_entry_done_button")
                }
            }
        }
    }
}

struct AuditLogFullView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var filterType: AuditLogEventType? = nil

    private var events: [AuditLogEntry] {
        let all = viewModel.auditLog.getAllEntries().reversed()
        if let filter = filterType {
            return all.filter { $0.eventType == filter }
        }
        return Array(all)
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        filterChip(title: "All", selected: filterType == nil) { filterType = nil }
                        ForEach(AuditLogEventType.allCases, id: \.self) { type in
                            filterChip(title: type.title, selected: filterType == type) { filterType = type }
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                }

                if events.isEmpty {
                    VStack(spacing: 12) {
                        Spacer()
                        Image(systemName: "clock.arrow.circlepath")
                            .font(.system(size: 44))
                            .foregroundColor(.secondary)
                        Text("No audit events recorded")
                            .font(.headline)
                        Spacer()
                    }
                } else {
                    List(events) { event in
                        HStack {
                            Image(systemName: iconFor(event.eventType))
                                .foregroundColor(colorFor(event.eventType))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(event.eventType.title)
                                    .font(.subheadline.weight(.medium))
                                if let ref = event.reference, !ref.isEmpty {
                                    Text(ref)
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                }
                            }
                            Spacer()
                            Text(formatTimestamp(event.timestamp))
                                .font(.caption2.monospacedDigit())
                                .foregroundColor(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Audit Log")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Clear", role: .destructive) {
                        viewModel.auditLog.clear()
                        viewModel.objectWillChange.send()
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("audit_log_done_button")
                }
            }
        }
    }

    private func filterChip(title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 11)
                .padding(.vertical, 6)
                .background(Capsule().fill(selected ? AegisTheme.navy : Color(.secondarySystemGroupedBackground)))
                .foregroundColor(selected ? .white : .primary)
        }
    }

    private func iconFor(_ type: AuditLogEventType) -> String {
        switch type {
        case .vaultUnlocked: return "lock.open.fill"
        case .vaultBackupCreated: return "externaldrive.fill.badge.checkmark"
        case .vaultAndroidBackupCreated: return "icloud.and.arrow.up"
        case .vaultExported: return "square.and.arrow.up"
        case .entryShared: return "qrcode"
        case .vaultUnlockFailedPassword, .vaultUnlockFailedBiometrics: return "exclamationmark.triangle.fill"
        }
    }

    private func colorFor(_ type: AuditLogEventType) -> Color {
        switch type {
        case .vaultUnlocked, .vaultBackupCreated, .vaultAndroidBackupCreated, .vaultExported: return .green
        case .entryShared: return AegisTheme.gold
        case .vaultUnlockFailedPassword, .vaultUnlockFailedBiometrics: return .red
        }
    }

    private func formatTimestamp(_ ms: Int64) -> String {
        let date = Date(timeIntervalSince1970: Double(ms) / 1000.0)
        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .short
        return formatter.string(from: date)
    }
}
