// SPDX-License-Identifier: GPL-3.0-only
//
// VaultListViewModel.swift
// AegisCore
//
// Secondary ViewModel for vault list presentation, group filtering, multi-select,
// icon resolution, and entry transfer, matching Aegis `EntryListView.java` and `MainActivity.java`.

import Foundation
import SwiftUI

@MainActor
public final class VaultListViewModel: ObservableObject {
    @Published public var query: EntryQuery
    @Published public var isMultiSelectMode: Bool = false
    @Published public var selectedEntryIDs: Set<UUID> = []
    @Published public var revealedEntryID: UUID? = nil
    @Published public var highlightedEntryID: UUID? = nil
    @Published public var activeGroupFilterNames: [String] = []
    @Published public var showingFavoritesOnly: Bool = false
    @Published public var lastCopiedEntryID: UUID? = nil
    @Published public var lastCopiedAt: Date? = nil

    private unowned let vaultViewModel: VaultViewModel

    public init(vaultViewModel: VaultViewModel) {
        self.vaultViewModel = vaultViewModel
        let prefs = vaultViewModel.preferences
        self.query = EntryQuery(
            searchText: "",
            selectedGroupIDs: prefs.groupFilterUUIDs,
            includeUngrouped: false,
            includeFavoritesOnly: false,
            searchInIssuer: prefs.isSearchBehaviorTypeEnabled(Preferences.searchInIssuer),
            searchInName: prefs.isSearchBehaviorTypeEnabled(Preferences.searchInName),
            searchInNote: prefs.isSearchBehaviorTypeEnabled(Preferences.searchInNote),
            searchInGroups: prefs.isSearchBehaviorTypeEnabled(Preferences.searchInGroups),
            sortCategory: prefs.currentSortCategory
        )
    }

    /// Computes filtered and sorted visible entries.
    public var displayedEntries: [VaultEntry] {
        var effectiveQuery = query
        effectiveQuery.sortCategory = vaultViewModel.preferences.currentSortCategory
        effectiveQuery.selectedGroupIDs = vaultViewModel.selectedGroupFilter
        effectiveQuery.searchText = vaultViewModel.searchText
        return EntryQueryEngine.execute(
            entries: vaultViewModel.entries,
            groups: vaultViewModel.groups,
            query: effectiveQuery,
            usageCounts: vaultViewModel.preferences.getUsageCounts(),
            lastUsedTimestamps: vaultViewModel.preferences.getLastUsedTimestamps()
        )
    }

    public func toggleGroupFilter(_ groupID: UUID) {
        if vaultViewModel.selectedGroupFilter.contains(groupID) {
            vaultViewModel.selectedGroupFilter.remove(groupID)
        } else {
            vaultViewModel.selectedGroupFilter.insert(groupID)
        }
        vaultViewModel.preferences.groupFilterUUIDs = vaultViewModel.selectedGroupFilter
        objectWillChange.send()
    }

    public func clearGroupFilters() {
        vaultViewModel.selectedGroupFilter.removeAll()
        vaultViewModel.preferences.groupFilterUUIDs = []
        objectWillChange.send()
    }

    public func enterMultiSelect() {
        isMultiSelectMode = true
        selectedEntryIDs.removeAll()
    }

    public func exitMultiSelect() {
        isMultiSelectMode = false
        selectedEntryIDs.removeAll()
    }

    public func toggleSelection(_ entryID: UUID) {
        if selectedEntryIDs.contains(entryID) {
            selectedEntryIDs.remove(entryID)
        } else {
            selectedEntryIDs.insert(entryID)
        }
    }

    public func selectAllDisplayed() {
        selectedEntryIDs = Set(displayedEntries.map { $0.id })
    }

    public func deleteSelected() {
        vaultViewModel.deleteEntries(selectedEntryIDs)
        exitMultiSelect()
    }

    public func assignGroupToSelected(_ groupID: UUID) {
        let selectedEntries = vaultViewModel.entries.filter { selectedEntryIDs.contains($0.id) }
        vaultViewModel.assignGroup(groupID, to: selectedEntries)
        exitMultiSelect()
    }

    public func notifyCopied(entryID: UUID, at date: Date = Date()) {
        lastCopiedEntryID = entryID
        lastCopiedAt = date
    }

    public func handleCopyOrReveal(entry: VaultEntry) {
        vaultViewModel.recordActivity()
        if vaultViewModel.isSelectionMode || isMultiSelectMode {
            toggleSelection(entry.id)
            return
        }
        if vaultViewModel.preferences.isTapToRevealEnabled && revealedEntryID != entry.id {
            revealedEntryID = entry.id
            vaultViewModel.handleTapToReveal(entryID: entry.id)
            if vaultViewModel.preferences.isEntryHighlightEnabled {
                highlightedEntryID = entry.id
                vaultViewModel.highlight(entryID: entry.id)
            }
            return
        }
        if vaultViewModel.preferences.isEntryHighlightEnabled {
            highlightedEntryID = entry.id
            vaultViewModel.highlight(entryID: entry.id)
        }
        if let code = vaultViewModel.generateCode(for: entry) {
            notifyCopied(entryID: entry.id)
            if vaultViewModel.preferences.copyBehavior != .never {
                UIPasteboard.general.string = code
            }
        }
    }
}

/// ViewModel for grouped entry sections (Aegis "Group" view mode / sectioned lists).
@MainActor
public final class GroupedVaultViewModel: ObservableObject {
    public struct Section: Identifiable, Equatable {
        public let id: String
        public let group: VaultGroup?
        public let entries: [VaultEntry]

        public var title: String {
            group?.name ?? "No group"
        }
    }

    @Published public private(set) var sections: [Section] = []

    public init() {}

    public func rebuild(entries: [VaultEntry], groups: [VaultGroup], sortCategory: SortCategory) {
        var byGroup: [UUID: [VaultEntry]] = [:]
        var ungrouped: [VaultEntry] = []

        for entry in entries {
            if entry.groups.isEmpty {
                ungrouped.append(entry)
            } else {
                for gid in entry.groups {
                    byGroup[gid, default: []].append(entry)
                }
            }
        }

        var built: [Section] = []
        for group in groups {
            if let list = byGroup[group.id], !list.isEmpty {
                built.append(Section(id: group.id.uuidString, group: group, entries: sorted(list, by: sortCategory)))
            }
        }
        if !ungrouped.isEmpty {
            built.append(Section(id: "ungrouped", group: nil, entries: sorted(ungrouped, by: sortCategory)))
        }
        sections = built
    }

    private func sorted(_ list: [VaultEntry], by category: SortCategory) -> [VaultEntry] {
        switch category {
        case .custom:
            return list
        case .account:
            return list.sorted { AegisComparators.accountNameAscending($0, $1) }
        case .accountReversed:
            return list.sorted { AegisComparators.accountNameDescending($0, $1) }
        case .issuer:
            return list.sorted { AegisComparators.issuerNameAscending($0, $1) }
        case .issuerReversed:
            return list.sorted { AegisComparators.issuerNameDescending($0, $1) }
        case .usageCount:
            return list.sorted { AegisComparators.usageCountDescending($0, $1, counts: [:]) }
        case .lastUsed:
            return list.sorted { AegisComparators.lastUsedDescending($0, $1, timestamps: [:]) }
        }
    }
}

/// ViewModel for entry editing/creation validation and live OTP preview.
@MainActor
public final class EntryEditViewModel: ObservableObject {
    @Published public var otpType: String = TotpInfo.id
    @Published public var issuer: String = ""
    @Published public var name: String = ""
    @Published public var secretInput: String = ""
    @Published public var algorithm: String = OtpInfo.defaultAlgorithm
    @Published public var digits: Int = OtpInfo.defaultDigits
    @Published public var period: Int = TotpInfo.defaultPeriod
    @Published public var counter: Int64 = 0
    @Published public var pin: String = ""
    @Published public var note: String = ""
    @Published public var isFavorite: Bool = false
    @Published public var selectedGroups: Set<UUID> = []
    @Published public var validationError: String? = nil
    @Published public var previewCode: String = "------"

    public init(existingEntry: VaultEntry? = nil) {
        if let entry = existingEntry {
            load(from: entry)
        }
    }

    public func load(from entry: VaultEntry) {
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
        refreshPreview()
    }

    public func applyDefaults(for type: String) {
        otpType = type
        switch type {
        case TotpInfo.id:
            algorithm = "SHA1"; digits = 6; period = 30
        case HotpInfo.id:
            algorithm = "SHA1"; digits = 6
        case SteamInfo.steamId:
            algorithm = "SHA1"; digits = 5; period = 30
        case YandexInfo.yandexId:
            algorithm = "SHA256"; digits = 8; period = 30
        case MotpInfo.motpId:
            algorithm = "MD5"; digits = 6; period = 10
        default:
            break
        }
        refreshPreview()
    }

    /// Validates current fields and returns a constructed `OtpInfo`.
    public func buildValidatedOtpInfo() throws -> OtpInfo {
        validationError = nil
        do {
            let info = try OTPValidationSuite.validateDraft(
                type: otpType,
                secretInput: secretInput,
                algorithm: algorithm,
                digits: digits,
                period: period,
                counter: counter,
                pin: pin.isEmpty ? nil : pin
            )
            return info
        } catch {
            validationError = error.localizedDescription
            throw error
        }
    }

    public func refreshPreview(at date: Date = Date()) {
        guard let info = try? OTPValidationSuite.validateDraft(
            type: otpType,
            secretInput: secretInput,
            algorithm: algorithm,
            digits: digits,
            period: period,
            counter: counter,
            pin: pin.isEmpty ? nil : pin
        ) else {
            previewCode = "------"
            return
        }
        previewCode = (try? info.getOtp(date: date)) ?? "------"
    }

    public func parsedUriPreview() -> String? {
        guard let info = try? OTPValidationSuite.validateDraft(
            type: otpType,
            secretInput: secretInput,
            algorithm: algorithm,
            digits: digits,
            period: period,
            counter: counter,
            pin: pin.isEmpty ? nil : pin
        ) else { return nil }
        let ga = GoogleAuthInfo(info: info, accountName: name, issuer: issuer)
        return try? ga.getUri().absoluteString
    }
}
