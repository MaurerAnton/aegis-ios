// SPDX-License-Identifier: GPL-3.0-only
//
// VaultAccessibilityAndSelection.swift
// AegisCore
//
// Selection workflows, keyboard search behavior, and accessibility metadata helpers
// matching Aegis `MainActivity.java`, `EntryHolder.java`, and `Dialogs.java` behaviors.

import Foundation

/// Manages multi-select state transitions and batch operations in the vault UI.
public final class VaultSelectionController {
    public private(set) var selectedIDs: Set<UUID> = []
    public private(set) var isActive: Bool = false

    public init() {}

    public func begin(from firstID: UUID? = nil) {
        isActive = true
        selectedIDs.removeAll()
        if let firstID = firstID {
            selectedIDs.insert(firstID)
        }
    }

    public func toggle(_ id: UUID) {
        if selectedIDs.contains(id) {
            selectedIDs.remove(id)
        } else {
            selectedIDs.insert(id)
        }
    }

    public func selectAll(in entries: [VaultEntry]) {
        selectedIDs = Set(entries.map { $0.id })
    }

    public func clear() {
        selectedIDs.removeAll()
        isActive = false
    }

    public func selectedEntries(from all: [VaultEntry]) -> [VaultEntry] {
        all.filter { selectedIDs.contains($0.id) }
    }

    /// Executes a batch export payload (URI list or encrypted JSON) for only selected entries.
    public func exportSelectedAsURIs(from all: [VaultEntry]) -> String {
        let entries = selectedEntries(from: all)
        return entries.compactMap { entry -> String? in
            let ga = GoogleAuthInfo(info: entry.info, accountName: entry.name, issuer: entry.issuer)
            return try? ga.getUri().absoluteString
        }.joined(separator: "\n")
    }
}

/// Keyboard shortcut / search-focus configuration matching Aegis `pref_focus_search` and `MainActivity`.
public final class SearchBarController {
    public var isSearchExpanded: Bool = false
    public var query: String = ""
    public var shouldFocusKeyboardOnOpen: Bool

    public init(shouldFocusKeyboardOnOpen: Bool = false) {
        self.shouldFocusKeyboardOnOpen = shouldFocusKeyboardOnOpen
    }

    public func expand() {
        isSearchExpanded = true
    }

    public func collapse() {
        isSearchExpanded = false
        query = ""
    }

    public func toggle() {
        if isSearchExpanded {
            collapse()
        } else {
            expand()
        }
    }
}

/// Tracks pinned/favorite ordering and quick-access shelf entries.
public struct FavoriteShelf {
    public static func favorites(from entries: [VaultEntry]) -> [VaultEntry] {
        entries.filter { $0.isFavorite && !$0.info.secret.isEmpty }
    }

    public static func topUsed(from entries: [VaultEntry], usageCounts: [UUID: Int], limit: Int = 5) -> [VaultEntry] {
        entries
            .filter { (usageCounts[$0.id] ?? 0) > 0 }
            .sorted { (usageCounts[$0.id] ?? 0) > (usageCounts[$1.id] ?? 0) }
            .prefix(limit)
            .map { $0 }
    }
}

/// Manages recently shared / exported entries and deduplication.
public final class RecentHistoryTracker {
    private var orderedIDs: [UUID] = []
    private let capacity: Int

    public init(capacity: Int = 20) {
        self.capacity = max(1, capacity)
    }

    public func record(_ id: UUID) {
        orderedIDs.removeAll { $0 == id }
        orderedIDs.insert(id, at: 0)
        if orderedIDs.count > capacity {
            orderedIDs = Array(orderedIDs.prefix(capacity))
        }
    }

    public func recentIDs() -> [UUID] {
        orderedIDs
    }

    public func clear() {
        orderedIDs.removeAll()
    }
}

/// Provides deterministic sorting stability comparison helpers used across tests and UI.
public enum StableEntryOrdering {
    public static func sortByIssuerStable(_ entries: [VaultEntry]) -> [VaultEntry] {
        entries
            .enumerated()
            .sorted { lhs, rhs in
                let cmp = IssuerNormalizer.compareIssuers(lhs.element.issuer, rhs.element.issuer)
                if cmp != .orderedSame { return cmp == .orderedAscending }
                let nameCmp = IssuerNormalizer.compareAccountNames(lhs.element.name, rhs.element.name)
                if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
                return lhs.offset < rhs.offset
            }
            .map { $0.element }
    }
}
