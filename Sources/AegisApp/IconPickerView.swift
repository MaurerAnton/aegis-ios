// SPDX-License-Identifier: GPL-3.0-only
//
// IconPickerView.swift
// AegisApp
//
// Icon picker dialog matching Aegis `IconPickerDialog.java`:
// - Suggested icons from installed icon packs & built-in issuer catalog
// - Browse all built-in icons by category
// - Add custom icon from Photos

import SwiftUI
import PhotosUI
import AegisCore

struct IconPickerView: View {
    let issuer: String
    let onSelect: (VaultEntryIcon?) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var selectedCategory: String? = nil
    @State private var searchText: String = ""
    @State private var photoItem: PhotosPickerItem? = nil
    @State private var errorMessage: String? = nil

    private var filteredDefinitions: [BuiltInIconDefinition] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return BuiltInIconCatalog.definitions.filter { def in
            if let cat = selectedCategory, def.category != cat { return false }
            if q.isEmpty { return true }
            return def.issuer.lowercased().contains(q)
                || def.aliases.contains(where: { $0.lowercased().contains(q) })
                || def.category.lowercased().contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .foregroundColor(.secondary)
                    TextField("Search icons...", text: $searchText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("icon_picker_search_field")
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 10).fill(Color(.secondarySystemGroupedBackground)))
                .padding(.horizontal, 16)
                .padding(.top, 10)

                if !issuer.isEmpty && searchText.isEmpty {
                    let suggested = BuiltInIconCatalog.suggest(for: issuer)
                    if !suggested.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Suggested for \"\(issuer)\"")
                                .font(.caption.weight(.semibold))
                                .foregroundColor(.secondary)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 10) {
                                    ForEach(suggested) { def in
                                        Button {
                                            onSelect(def.generateIcon())
                                            dismiss()
                                        } label: {
                                            VStack(spacing: 4) {
                                                Text(String(def.issuer.prefix(2)).uppercased())
                                                    .font(.headline.bold())
                                                    .foregroundColor(.white)
                                                    .frame(width: 48, height: 48)
                                                    .background(RoundedRectangle(cornerRadius: 12).fill(hexColor(def.brandColorHex)))
                                                Text(def.issuer)
                                                    .font(.caption2)
                                                    .lineLimit(1)
                                                    .frame(width: 56)
                                            }
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.top, 12)
                    }
                }

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        categoryChip(title: "All", selected: selectedCategory == nil) { selectedCategory = nil }
                        ForEach(BuiltInIconCatalog.categories, id: \.self) { cat in
                            categoryChip(title: cat, selected: selectedCategory == cat) { selectedCategory = cat }
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                }

                ScrollView {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 72), spacing: 12)], spacing: 14) {
                        // Remove icon button
                        Button {
                            onSelect(nil)
                            dismiss()
                        } label: {
                            VStack(spacing: 4) {
                                Image(systemName: "nosign")
                                    .font(.title2)
                                    .foregroundColor(.secondary)
                                    .frame(width: 52, height: 52)
                                    .background(RoundedRectangle(cornerRadius: 12).stroke(Color.secondary.opacity(0.3), lineWidth: 1))
                                Text("None")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .buttonStyle(.plain)

                        ForEach(filteredDefinitions) { def in
                            Button {
                                onSelect(def.generateIcon())
                                dismiss()
                            } label: {
                                VStack(spacing: 4) {
                                    Text(String(def.issuer.prefix(2)).uppercased())
                                        .font(.headline.bold())
                                        .foregroundColor(.white)
                                        .frame(width: 52, height: 52)
                                        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(hexColor(def.brandColorHex)))
                                    Text(def.issuer)
                                        .font(.caption2)
                                        .lineLimit(1)
                                        .frame(width: 70)
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("icon_pick_\(def.id)")
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Select Icon")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    PhotosPicker(selection: $photoItem, matching: .images) {
                        Label("Photo", systemImage: "photo")
                    }
                    .onChange(of: photoItem) { newItem in
                        guard let newItem = newItem else { return }
                        Task {
                            if let data = try? await newItem.loadTransferable(type: Data.self) {
                                do {
                                    let icon = try IconImageProcessor.processImageData(data)
                                    onSelect(icon)
                                    dismiss()
                                } catch {
                                    errorMessage = error.localizedDescription
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func categoryChip(title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(Capsule().fill(selected ? AegisTheme.navy : Color(.secondarySystemGroupedBackground)))
                .foregroundColor(selected ? .white : .primary)
        }
    }

    private func hexColor(_ hex: String) -> Color {
        var value: UInt64 = 0
        Scanner(string: hex).scanHexInt64(&value)
        let r = Double((value >> 16) & 0xFF) / 255.0
        let g = Double((value >> 8) & 0xFF) / 255.0
        let b = Double(value & 0xFF) / 255.0
        return Color(red: r, green: g, blue: b)
    }
}
