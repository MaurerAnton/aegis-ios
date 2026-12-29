// SPDX-License-Identifier: GPL-3.0-only
//
// MainVaultView.swift
// AegisApp
//
// Main vault screen matching Aegis `MainActivity` + `EntryListView`:
// - Search bar, group filter chips, sort menu, multi-select mode
// - Normal / Compact / Small / Tiles view modes
// - Live TOTP countdown ring/bars, tap-to-copy with clipboard & toast, tap-to-reveal, next code preview
// - HOTP counter display & increment
// - Quick actions: Scan QR, Add manually, Import, Settings, Lock

import SwiftUI
import UIKit
import AegisCore

struct MainVaultView: View {
    @ObservedObject var viewModel: VaultViewModel
    let isAmoled: Bool

    @State private var showScanner = false
    @State private var showManualAdd = false
    @State private var showSettings = false
    @State private var showGroups = false
    @State private var showImport = false
    @State private var showAssignIcons = false
    @State private var sharingEntry: VaultEntry? = nil
    @State private var editingEntry: VaultEntry? = nil
    @State private var scanError: String? = nil

    private var entries: [VaultEntry] {
        viewModel.visibleEntries
    }

    private var columns: [GridItem] {
        if viewModel.preferences.currentViewMode.spanCount == 2 {
            return [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)]
        }
        return [GridItem(.flexible(), spacing: 0)]
    }

    var body: some View {
        NavigationStack {
            ZStack(alignment: .bottomTrailing) {
                VStack(spacing: 0) {
                    searchBar
                    if !viewModel.groups.isEmpty {
                        groupFilterBar
                    }
                    if viewModel.isSelectionMode {
                        selectionBanner
                    }
                    if entries.isEmpty {
                        emptyStateView
                    } else {
                        entriesList
                    }
                }
                .background(isAmoled ? Color.black : Color(.systemGroupedBackground))

                if !viewModel.isSelectionMode {
                    addButton
                        .padding(.trailing, 20)
                        .padding(.bottom, 22)
                }
            }
            .navigationTitle("Aegis Authenticator")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbarContent }
            .sheet(isPresented: $showScanner) {
                ScannerView { scanned in
                    showScanner = false
                    handleScannedPayload(scanned)
                }
            }
            .sheet(isPresented: $showManualAdd) {
                EntryEditView(viewModel: viewModel, existingEntry: nil)
            }
            .sheet(item: $editingEntry) { entry in
                EntryEditView(viewModel: viewModel, existingEntry: entry)
            }
            .sheet(isPresented: $showSettings) {
                SettingsView(viewModel: viewModel)
            }
            .sheet(isPresented: $showGroups) {
                GroupsView(viewModel: viewModel)
            }
            .sheet(isPresented: $showImport) {
                ImportFileView(viewModel: viewModel)
            }
            .sheet(isPresented: $showAssignIcons) {
                AssignIconsView(viewModel: viewModel)
            }
            .sheet(item: $sharingEntry) { entry in
                ShareEntryView(entry: entry)
            }
            .alert("Scan Result", isPresented: Binding(
                get: { scanError != nil },
                set: { if !$0 { scanError = nil } }
            )) {
                Button("OK", role: .cancel) { scanError = nil }
            } message: {
                Text(scanError ?? "")
            }
        }
    }

    // MARK: Toolbar

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        if viewModel.isSelectionMode {
            ToolbarItem(placement: .navigationBarLeading) {
                Button("Cancel") {
                    viewModel.toggleSelectionMode()
                }
                .accessibilityIdentifier("selection_cancel_button")
            }
            ToolbarItem(placement: .navigationBarTrailing) {
                Menu {
                    if let firstId = viewModel.selectedEntryIDs.first,
                       let firstEntry = viewModel.entries.first(where: { $0.id == firstId }) {
                        Button {
                            sharingEntry = firstEntry
                        } label: {
                            Label("Share selected", systemImage: "square.and.arrow.up")
                        }
                    }
                    Button(role: .destructive) {
                        viewModel.deleteEntries(viewModel.selectedEntryIDs)
                        viewModel.statusMessage = "Deleted \(viewModel.selectedEntryIDs.count) entries"
                    } label: {
                        Label("Delete selected (\(viewModel.selectedEntryIDs.count))", systemImage: "trash")
                    }
                    .accessibilityIdentifier("selection_delete_button")
                } label: {
                    Text("Actions")
                }
                .accessibilityIdentifier("selection_actions_menu")
            }
        } else {
            ToolbarItem(placement: .navigationBarLeading) {
                Menu {
                    Button {
                        showGroups = true
                    } label: {
                        Label("Manage Groups", systemImage: "folder")
                    }
                    .accessibilityIdentifier("menu_groups_button")

                    Button {
                        showImport = true
                    } label: {
                        Label("Import Backup", systemImage: "square.and.arrow.down")
                    }
                    .accessibilityIdentifier("menu_import_button")

                    Button {
                        viewModel.toggleSelectionMode()
                    } label: {
                        Label("Select Entries", systemImage: "checkmark.circle")
                    }

                    Button {
                        showAssignIcons = true
                    } label: {
                        Label("Assign Icons", systemImage: "wand.and.stars")
                    }
                    .accessibilityIdentifier("menu_assign_icons_button")

                    if viewModel.repository.isEncryptionEnabled {
                        Button(role: .destructive) {
                            viewModel.lock()
                        } label: {
                            Label("Lock Vault", systemImage: "lock.fill")
                        }
                        .accessibilityIdentifier("menu_lock_button")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityIdentifier("main_overflow_menu")
            }

            ToolbarItem(placement: .navigationBarTrailing) {
                HStack(spacing: 12) {
                    sortMenu
                    Button {
                        showSettings = true
                    } label: {
                        Image(systemName: "gearshape")
                    }
                    .accessibilityIdentifier("main_settings_button")
                }
            }
        }
    }

    private var sortMenu: some View {
        Menu {
            ForEach(SortCategory.allCases) { cat in
                Button {
                    viewModel.preferences.currentSortCategory = cat
                    viewModel.objectWillChange.send()
                } label: {
                    if viewModel.preferences.currentSortCategory == cat {
                        Label(cat.title, systemImage: "checkmark")
                    } else {
                        Text(cat.title)
                    }
                }
                .accessibilityIdentifier("sort_option_\(cat.rawValue)")
            }
        } label: {
            Image(systemName: "arrow.up.arrow.down")
        }
        .accessibilityIdentifier("main_sort_button")
    }

    // MARK: Search & Group Filter

    private var searchBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundColor(.secondary)
            TextField("Search tokens", text: $viewModel.searchText)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityIdentifier("main_search_field")
            if !viewModel.searchText.isEmpty {
                Button {
                    viewModel.searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundColor(.secondary)
                }
                .accessibilityIdentifier("main_search_clear_button")
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(isAmoled ? AegisTheme.cardAmoled : Color(.secondarySystemGroupedBackground))
        )
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private var groupFilterBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                groupChip(title: "All", selected: viewModel.selectedGroupFilter.isEmpty, id: "group_chip_all") {
                    viewModel.selectedGroupFilter.removeAll()
                    viewModel.preferences.groupFilterUUIDs = []
                }
                ForEach(viewModel.groups) { group in
                    let selected = viewModel.selectedGroupFilter.contains(group.id)
                    groupChip(title: group.name, selected: selected, id: "group_chip_\(group.name)") {
                        if selected {
                            viewModel.selectedGroupFilter.remove(group.id)
                        } else {
                            viewModel.selectedGroupFilter.insert(group.id)
                        }
                        viewModel.preferences.groupFilterUUIDs = viewModel.selectedGroupFilter
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 6)
        }
    }

    private func groupChip(title: String, selected: Bool, id: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(.medium))
                .padding(.horizontal, 13)
                .padding(.vertical, 6)
                .background(
                    Capsule().fill(selected ? AegisTheme.navy : (isAmoled ? AegisTheme.cardAmoled : Color(.secondarySystemGroupedBackground)))
                )
                .foregroundColor(selected ? .white : .primary)
                .overlay(
                    Capsule().stroke(selected ? AegisTheme.gold : Color.primary.opacity(0.12), lineWidth: 1)
                )
        }
        .accessibilityIdentifier(id)
    }

    private var selectionBanner: some View {
        HStack {
            Text("\(viewModel.selectedEntryIDs.count) selected")
                .font(.subheadline.weight(.semibold))
            Spacer()
            Button("Select all") {
                for e in entries { viewModel.selectedEntryIDs.insert(e.id) }
            }
            .font(.subheadline)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(AegisTheme.gold.opacity(0.18))
    }

    // MARK: Empty state

    private var emptyStateView: some View {
        VStack(spacing: 16) {
            Spacer()
            Image(systemName: "shield.slash")
                .font(.system(size: 54))
                .foregroundColor(.secondary.opacity(0.6))
            Text(viewModel.searchText.isEmpty ? "No tokens yet" : "No matching tokens")
                .font(.title3.bold())
                .accessibilityIdentifier("vault_empty_title")
            Text(viewModel.searchText.isEmpty
                 ? "Tap + to scan a QR code or enter a token manually."
                 : "Try adjusting your search query or group filters.")
                .font(.subheadline)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 36)
            Spacer()
        }
    }

    // MARK: Entries list

    private var entriesList: some View {
        ScrollView {
            LazyVGrid(columns: columns, spacing: viewModel.preferences.currentViewMode.itemOffset) {
                ForEach(entries) { entry in
                    entryItemView(entry)
                        .padding(.horizontal, viewModel.preferences.currentViewMode.spanCount == 2 ? 0 : 16)
                }
            }
            .padding(.vertical, 8)
            .padding(.bottom, 96)
        }
    }

    @ViewBuilder
    private func entryItemView(_ entry: VaultEntry) -> some View {
        let isRevealed = viewModel.revealedEntryID == entry.id
        let isHighlighted = viewModel.highlightedEntryID == entry.id
        EntryCardView(
            viewModel: viewModel,
            entry: entry,
            isAmoled: isAmoled,
            isRevealed: isRevealed,
            isHighlighted: isHighlighted,
            onTap: { handleEntryTap(entry) },
            onLongPress: {
                if !viewModel.isSelectionMode {
                    viewModel.isSelectionMode = true
                    viewModel.toggleSelection(for: entry.id)
                }
            },
            onEdit: { editingEntry = entry },
            onShare: { sharingEntry = entry }
        )
    }

    // MARK: FAB

    private var addButton: some View {
        Menu {
            Button {
                showScanner = true
            } label: {
                Label("Scan QR Code", systemImage: "qrcode.viewfinder")
            }
            .accessibilityIdentifier("fab_scan_qr_button")

            Button {
                showManualAdd = true
            } label: {
                Label("Enter manually", systemImage: "square.and.pencil")
            }
            .accessibilityIdentifier("fab_manual_add_button")

            Button {
                showImport = true
            } label: {
                Label("Import backup", systemImage: "square.and.arrow.down")
            }
            .accessibilityIdentifier("fab_import_button")
        } label: {
            Image(systemName: "plus")
                .font(.title2.weight(.bold))
                .foregroundColor(.white)
                .frame(width: 58, height: 58)
                .background(Circle().fill(AegisTheme.navy))
                .overlay(Circle().stroke(AegisTheme.gold, lineWidth: 2))
                .shadow(color: Color.black.opacity(0.28), radius: 8, y: 4)
        }
        .accessibilityIdentifier("main_add_fab")
    }

    // MARK: Actions

    private func handleEntryTap(_ entry: VaultEntry) {
        viewModel.recordActivity()
        if viewModel.isSelectionMode {
            viewModel.toggleSelection(for: entry.id)
            return
        }

        if viewModel.preferences.isTapToRevealEnabled && viewModel.revealedEntryID != entry.id {
            viewModel.handleTapToReveal(entryID: entry.id)
            if viewModel.preferences.isEntryHighlightEnabled {
                viewModel.highlight(entryID: entry.id)
            }
            return
        }

        if viewModel.preferences.isEntryHighlightEnabled {
            viewModel.highlight(entryID: entry.id)
        }

        copyCode(for: entry)
    }

    private func copyCode(for entry: VaultEntry) {
        guard let code = viewModel.generateCode(for: entry) else {
            viewModel.statusMessage = "Cannot generate code (missing secret or PIN)"
            return
        }
        let behavior = viewModel.preferences.copyBehavior
        if behavior != .never {
            UIPasteboard.general.string = code
            viewModel.statusMessage = "Copied \(entry.issuer.isEmpty ? entry.name : entry.issuer)"
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
        }
    }

    private func handleScannedPayload(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("otpauth-migration://") {
            do {
                let export = try GoogleAuthInfo.parseExportUri(trimmed)
                for info in export.entries {
                    let entry = VaultEntry(googleAuthInfo: info)
                    viewModel.repository.addEntry(entry)
                }
                viewModel.save()
                viewModel.refreshFromRepository()
                viewModel.statusMessage = "Imported \(export.entries.count) token(s)"
            } catch {
                scanError = "Failed to import migration QR: \(error.localizedDescription)"
            }
            return
        }
        if trimmed.lowercased().hasPrefix("otpauth://") || trimmed.lowercased().hasPrefix("motp://") {
            do {
                let info = try GoogleAuthInfo.parseUri(trimmed)
                let entry = VaultEntry(googleAuthInfo: info)
                viewModel.repository.addEntry(entry)
                viewModel.save()
                viewModel.refreshFromRepository()
                viewModel.statusMessage = "Added \(info.issuer.isEmpty ? info.accountName : info.issuer)"
            } catch {
                scanError = "Invalid otpauth URI: \(error.localizedDescription)"
            }
            return
        }
        scanError = "Unrecognized QR code content."
    }
}

// MARK: - EntryCardView

struct EntryCardView: View {
    @ObservedObject var viewModel: VaultViewModel
    let entry: VaultEntry
    let isAmoled: Bool
    let isRevealed: Bool
    let isHighlighted: Bool
    let onTap: () -> Void
    let onLongPress: () -> Void
    let onEdit: () -> Void
    let onShare: () -> Void

    private var remainingSeconds: Int {
        viewModel.secondsRemaining(for: entry)
    }

    private var progress: Double {
        guard let totp = entry.info as? TotpInfo else { return 1.0 }
        let period = max(1, totp.period)
        return Double(remainingSeconds) / Double(period)
    }

    private var rawCode: String {
        (try? entry.info.getOtp(date: viewModel.currentDate)) ?? "------"
    }

    private var displayCode: String {
        if viewModel.preferences.isTapToRevealEnabled && !isRevealed && viewModel.revealedEntryID != entry.id {
            return String(repeating: "•", count: min(entry.info.digits, 8))
        }
        return viewModel.preferences.codeGroupSize.format(rawCode)
    }

    private var isDark: Bool {
        isAmoled || false
    }

    var body: some View {
        let mode = viewModel.preferences.currentViewMode
        Button(action: onTap) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 12) {
                    if viewModel.isSelectionMode {
                        Image(systemName: viewModel.selectedEntryIDs.contains(entry.id) ? "checkmark.circle.fill" : "circle")
                            .foregroundColor(AegisTheme.gold)
                            .font(.title3)
                    }
                    if viewModel.preferences.isIconVisible && mode != .compact && mode != .small {
                        iconView
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(entry.issuer.isEmpty ? entry.name : entry.issuer)
                            .font(mode == .tiles ? .subheadline.weight(.semibold) : .headline)
                            .lineLimit(1)
                        if !entry.name.isEmpty && entry.issuer != entry.name {
                            Text(entry.name)
                                .font(.caption)
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer()
                    if entry.isFavorite {
                        Image(systemName: "star.fill")
                            .font(.caption)
                            .foregroundColor(AegisTheme.gold)
                    }
                }

                HStack(alignment: .center, spacing: 10) {
                    Text(displayCode)
                        .font(.system(size: mode == .small ? 22 : (mode == .tiles ? 22 : 28), weight: .bold, design: .monospaced))
                        .foregroundColor(isHighlighted ? AegisTheme.gold : .primary)
                        .minimumScaleFactor(0.7)
                        .lineLimit(1)
                        .accessibilityIdentifier("entry_code_\(entry.issuer.isEmpty ? entry.name : entry.issuer)")
                    Spacer()
                    if entry.info.isTimeBased && viewModel.preferences.showExpirationState {
                        countdownRing
                    } else if let hotp = entry.info as? HotpInfo {
                        Text("#\(hotp.counter)")
                            .font(.caption.monospacedDigit())
                            .foregroundColor(.secondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Capsule().fill(Color.secondary.opacity(0.16)))
                    }
                }

                if viewModel.preferences.showNextCode && entry.info.isTimeBased,
                   let next = viewModel.nextCode(for: entry) {
                    Text("Next: \(next)")
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                }
            }
            .padding(mode == .compact ? 10 : (mode == .small ? 10 : 14))
            .frame(maxWidth: .infinity, alignment: .leading)
            .aegisCard(isAmoled: isAmoled, highlighted: isHighlighted)
        }
        .buttonStyle(.plain)
        .simultaneousGesture(
            LongPressGesture(minimumDuration: 0.45).onEnded { _ in
                UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                onLongPress()
            }
        )
        .contextMenu {
            Button {
                onEdit()
            } label: {
                Label("Edit", systemImage: "pencil")
            }
            Button {
                onShare()
            } label: {
                Label("Share QR / URI", systemImage: "qrcode")
            }
            Button(role: .destructive) {
                viewModel.deleteEntry(entry)
            } label: {
                Label("Delete", systemImage: "trash")
            }
        }
        .accessibilityIdentifier("entry_card_\(entry.issuer.isEmpty ? entry.name : entry.issuer)")
    }

    private var iconView: some View {
        let label = AegisTheme.initial(for: entry.issuer, name: entry.name)
        return ZStack {
            if let icon = entry.icon, let uiImg = UIImage(data: icon.bytes) {
                Image(uiImage: uiImg)
                    .resizable()
                    .scaledToFill()
            } else {
                Circle().fill(AegisTheme.monogramColor(for: entry.issuer.isEmpty ? entry.name : entry.issuer))
                Text(label)
                    .font(.headline.bold())
                    .foregroundColor(.white)
            }
        }
        .frame(width: 38, height: 38)
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var countdownRing: some View {
        let urgent = remainingSeconds <= 5
        let color: Color = urgent ? .red : AegisTheme.gold
        return ZStack {
            Circle()
                .stroke(color.opacity(0.2), lineWidth: 4)
            Circle()
                .trim(from: 0, to: max(0.02, min(1.0, progress)))
                .stroke(color, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 0.25), value: progress)
            Text("\(remainingSeconds)")
                .font(.caption2.monospacedDigit().weight(.semibold))
                .foregroundColor(color)
        }
        .frame(width: 32, height: 32)
    }
}
