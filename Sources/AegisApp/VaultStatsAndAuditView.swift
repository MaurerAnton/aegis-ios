// SPDX-License-Identifier: GPL-3.0-only
//
// VaultStatsAndAuditView.swift
// AegisApp
//
// Vault statistics dashboard and security audit view.

import SwiftUI
import AegisCore

struct VaultStatsAndAuditView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    private var stats: VaultStatistics {
        VaultStatisticsEngine.compute(entries: viewModel.entries, groups: viewModel.groups)
    }

    private var findings: [SecurityAuditFinding] {
        SecurityAuditEngine.audit(repository: viewModel.repository, preferences: viewModel.preferences)
    }

    private var duplicates: [DuplicateGroup] {
        DuplicateDetector.findDuplicates(in: viewModel.entries)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Summary cards
                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                        statCard(title: "Tokens", value: "\(stats.totalEntries)", icon: "key.fill")
                        statCard(title: "Groups", value: "\(stats.totalGroups)", icon: "folder.fill")
                        statCard(title: "Favorites", value: "\(stats.favoriteCount)", icon: "star.fill")
                    }

                    // Security audit
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Security Audit")
                            .font(.headline)
                        if findings.isEmpty {
                            HStack(spacing: 10) {
                                Image(systemName: "checkmark.shield.fill")
                                    .foregroundColor(.green)
                                Text("No security issues detected.")
                                    .font(.subheadline)
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .aegisCard(isAmoled: false)
                        } else {
                            ForEach(findings) { finding in
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: iconFor(finding.severity))
                                        .foregroundColor(colorFor(finding.severity))
                                        .font(.title3)
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(finding.title)
                                            .font(.subheadline.weight(.semibold))
                                        Text(finding.detail)
                                            .font(.caption)
                                            .foregroundColor(.secondary)
                                    }
                                    Spacer()
                                }
                                .padding(12)
                                .aegisCard(isAmoled: false)
                            }
                        }
                    }

                    // Duplicate resolution
                    if !duplicates.isEmpty {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Duplicate Tokens (\(duplicates.count))")
                                .font(.headline)
                            ForEach(duplicates) { group in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(group.primary.issuer.isEmpty ? group.primary.name : group.primary.issuer)
                                            .font(.subheadline.weight(.semibold))
                                        Text("\(group.duplicates.count) duplicate(s) share the same secret")
                                            .font(.caption)
                                            .foregroundColor(.secondary)
                                    }
                                    Spacer()
                                    Button("Merge") {
                                        DuplicateDetector.merge(group: group, in: viewModel.repository)
                                        viewModel.save()
                                        viewModel.refreshFromRepository()
                                        viewModel.statusMessage = "Merged duplicates"
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(AegisTheme.navy)
                                    .accessibilityIdentifier("audit_merge_duplicate_button")
                                }
                                .padding(12)
                                .aegisCard(isAmoled: false)
                            }
                        }
                    }

                    // Breakdown by type
                    VStack(alignment: .leading, spacing: 10) {
                        Text("By Type")
                            .font(.headline)
                        ForEach(stats.byType.keys.sorted(), id: \.self) { type in
                            HStack {
                                Text(type.uppercased())
                                    .font(.subheadline.weight(.medium))
                                Spacer()
                                Text("\(stats.byType[type] ?? 0)")
                                    .font(.subheadline.monospacedDigit())
                                    .foregroundColor(.secondary)
                            }
                            .padding(.vertical, 4)
                        }
                    }
                    .padding(14)
                    .aegisCard(isAmoled: false)

                    // Top issuers
                    if !stats.byIssuerTop.isEmpty {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Top Issuers")
                                .font(.headline)
                            ForEach(stats.byIssuerTop, id: \.issuer) { item in
                                HStack {
                                    Text(item.issuer)
                                        .font(.subheadline)
                                    Spacer()
                                    Text("\(item.count)")
                                        .font(.caption.monospacedDigit())
                                        .foregroundColor(.secondary)
                                }
                            }
                        }
                        .padding(14)
                        .aegisCard(isAmoled: false)
                    }
                }
                .padding(16)
            }
            .background(Color(.systemGroupedBackground).ignoresSafeArea())
            .navigationTitle("Statistics & Audit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("stats_done_button")
                }
            }
        }
    }

    private func statCard(title: String, value: String, icon: String) -> some View {
        VStack(spacing: 6) {
            Image(systemName: icon)
                .foregroundColor(AegisTheme.gold)
            Text(value)
                .font(.title2.bold().monospacedDigit())
            Text(title)
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 14)
        .aegisCard(isAmoled: false)
    }

    private func iconFor(_ severity: AuditSeverity) -> String {
        switch severity {
        case .critical: return "xmark.octagon.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .info: return "info.circle.fill"
        }
    }

    private func colorFor(_ severity: AuditSeverity) -> Color {
        switch severity {
        case .critical: return .red
        case .warning: return .orange
        case .info: return .blue
        }
    }
}
