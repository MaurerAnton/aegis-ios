// SPDX-License-Identifier: GPL-3.0-only
//
// AssignIconsView.swift
// AegisApp
//
// Batch Assign Icons flow matching Aegis `AssignIconsActivity` & `AssignIconAdapter`.

import SwiftUI
import AegisCore

struct AssignIconsView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var resolver: IconResolver?
    @State private var items: [AssignIconEntry] = []
    @State private var statusMessage: String? = nil

    var body: some View {
        NavigationStack {
            Group {
                if items.isEmpty {
                    VStack(spacing: 14) {
                        Image(systemName: "wand.and.stars")
                            .font(.system(size: 48))
                            .foregroundColor(AegisTheme.gold)
                        Text("Assign Icons")
                            .font(.title3.bold())
                        Text("Install an Aegis icon pack (.zip) in Settings to automatically match icons to your tokens by issuer name.")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 32)
                    }
                } else {
                    List {
                        ForEach($items) { $item in
                            VStack(alignment: .leading, spacing: 10) {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.issuer.isEmpty ? item.accountName : item.issuer)
                                            .font(.headline)
                                        if !item.accountName.isEmpty {
                                            Text(item.accountName)
                                                .font(.caption)
                                                .foregroundColor(.secondary)
                                        }
                                    }
                                    Spacer()
                                    if item.selectedCandidate != nil {
                                        Image(systemName: "checkmark.circle.fill")
                                            .foregroundColor(.green)
                                    }
                                }
                                if !item.suggestedIcons.isEmpty {
                                    ScrollView(.horizontal, showsIndicators: false) {
                                        HStack(spacing: 8) {
                                            ForEach(item.suggestedIcons.prefix(8)) { candidate in
                                                Button {
                                                    item.selectedCandidate = candidate
                                                } label: {
                                                    Text(candidate.displayName.prefix(2).uppercased())
                                                        .font(.caption.weight(.bold))
                                                        .frame(width: 36, height: 36)
                                                        .background(
                                                            RoundedRectangle(cornerRadius: 8)
                                                                .fill(item.selectedCandidate == candidate ? AegisTheme.navy : Color.secondary.opacity(0.2))
                                                        )
                                                        .foregroundColor(item.selectedCandidate == candidate ? .white : .primary)
                                                        .overlay(
                                                            RoundedRectangle(cornerRadius: 8)
                                                                .stroke(item.selectedCandidate == candidate ? AegisTheme.gold : Color.clear, lineWidth: 2)
                                                        )
                                                }
                                                .buttonStyle(.plain)
                                            }
                                        }
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .navigationTitle("Assign Icons")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Close") { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Assign") { applyAssignments() }
                        .font(.headline)
                        .disabled(items.filter { $0.selectedCandidate != nil }.isEmpty)
                        .accessibilityIdentifier("assign_icons_apply_button")
                }
            }
            .onAppear {
                let res = IconResolver(iconPackManager: viewModel.iconPackManager, baseDirectory: viewModel.baseDirectory)
                self.resolver = res
                self.items = res.buildAssignIconEntries(from: viewModel.entries)
            }
        }
    }

    private func applyAssignments() {
        guard let resolver = resolver else { return }
        var assigned = 0
        for item in items {
            guard let candidate = item.selectedCandidate,
                  let icon = resolver.resolveIcon(for: candidate),
                  let entry = viewModel.entries.first(where: { $0.id == item.id }) else {
                continue
            }
            entry.icon = icon
            viewModel.updateEntry(entry)
            assigned += 1
        }
        viewModel.statusMessage = "Assigned icons to \(assigned) token(s)"
        dismiss()
    }
}
