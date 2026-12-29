// SPDX-License-Identifier: GPL-3.0-only
//
// GroupsView.swift
// AegisApp
//
// Group manager matching Aegis `GroupManagerActivity`: create, rename, delete, view entry counts.

import SwiftUI
import AegisCore

struct GroupsView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var newGroupName: String = ""
    @State private var renamingGroup: VaultGroup? = nil
    @State private var renameText: String = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    TextField("New group name", text: $newGroupName)
                        .padding(11)
                        .background(RoundedRectangle(cornerRadius: 10).fill(Color(.secondarySystemGroupedBackground)))
                        .accessibilityIdentifier("groups_new_name_field")
                    Button("Add") {
                        let trimmed = newGroupName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty else { return }
                        viewModel.addGroup(name: trimmed)
                        newGroupName = ""
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(AegisTheme.navy)
                    .accessibilityIdentifier("groups_add_button")
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                if viewModel.groups.isEmpty {
                    VStack(spacing: 12) {
                        Spacer()
                        Image(systemName: "folder.badge.plus")
                            .font(.system(size: 44))
                            .foregroundColor(.secondary)
                        Text("No groups yet")
                            .font(.headline)
                        Text("Create groups above to organize and filter your 2FA tokens.")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 32)
                        Spacer()
                    }
                } else {
                    List {
                        ForEach(viewModel.groups) { group in
                            let count = viewModel.entries.filter { $0.groups.contains(group.id) }.count
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(group.name)
                                        .font(.body.weight(.medium))
                                    Text("\(count) token\(count == 1 ? "" : "s")")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                }
                                Spacer()
                                Button {
                                    renamingGroup = group
                                    renameText = group.name
                                } label: {
                                    Image(systemName: "pencil")
                                        .foregroundColor(AegisTheme.navy)
                                }
                                .buttonStyle(.plain)
                                .accessibilityIdentifier("group_rename_\(group.name)")

                                Button(role: .destructive) {
                                    viewModel.deleteGroup(group)
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.plain)
                                .accessibilityIdentifier("group_delete_\(group.name)")
                            }
                        }
                    }
                }
            }
            .navigationTitle("Groups")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .accessibilityIdentifier("groups_done_button")
                }
            }
            .alert("Rename Group", isPresented: Binding(
                get: { renamingGroup != nil },
                set: { if !$0 { renamingGroup = nil } }
            )) {
                TextField("Group name", text: $renameText)
                Button("Save") {
                    if let g = renamingGroup {
                        viewModel.renameGroup(g, newName: renameText)
                    }
                    renamingGroup = nil
                }
                Button("Cancel", role: .cancel) { renamingGroup = nil }
            }
        }
    }
}
