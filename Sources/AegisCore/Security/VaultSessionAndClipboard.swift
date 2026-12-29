// SPDX-License-Identifier: GPL-3.0-only
//
// VaultSessionAndClipboard.swift
// AegisCore
//
// Clipboard auto-clear manager, session inactivity monitor, and QR payload utilities
// matching Aegis `util/ClipboardUtils.java`, `AegisActivity.java`, and `helpers/QrCodeHelper.java`.

import Foundation
import UIKit

/// Manages copied OTP clipboard contents with automatic clearance after a configurable interval.
@MainActor
public final class ClipboardSessionManager: ObservableObject {
    @Published public private(set) var hasPendingClear: Bool = false
    @Published public private(set) var lastCopiedText: String? = nil
    @Published public private(set) var lastCopiedTimestamp: Date? = nil

    private var clearWorkItem: DispatchWorkItem?
    public var autoClearInterval: TimeInterval

    public init(autoClearInterval: TimeInterval = 60) {
        self.autoClearInterval = autoClearInterval
    }

    deinit {
        clearWorkItem?.cancel()
    }

    /// Copies an OTP code to the clipboard and schedules an automatic clear.
    public func copyToClipboard(_ text: String, clearAfter seconds: TimeInterval? = nil) {
        UIPasteboard.general.string = text
        lastCopiedText = text
        lastCopiedTimestamp = Date()
        hasPendingClear = true

        clearWorkItem?.cancel()
        let interval = seconds ?? autoClearInterval
        let item = DispatchWorkItem { [weak self] in
            Task { @MainActor in
                self?.clearIfStillMatching(text)
            }
        }
        clearWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + interval, execute: item)
    }

    /// Clears the clipboard only if it still contains the previously copied code.
    public func clearIfStillMatching(_ expected: String) {
        if UIPasteboard.general.string == expected {
            UIPasteboard.general.string = ""
        }
        hasPendingClear = false
        lastCopiedText = nil
    }

    /// Manually clears clipboard immediately.
    public func clearNow() {
        clearWorkItem?.cancel()
        if let text = lastCopiedText {
            clearIfStillMatching(text)
        } else {
            hasPendingClear = false
        }
    }
}

/// Tracks unlock session inactivity and evaluates whether the vault should auto-lock.
public final class SessionInactivityTracker {
    public private(set) var lastActivityDate: Date
    public private(set) var unlockedAt: Date?
    private let timeoutProvider: () -> Int

    public init(initialDate: Date = Date(), timeoutProvider: @escaping () -> Int = { -1 }) {
        self.lastActivityDate = initialDate
        self.timeoutProvider = timeoutProvider
    }

    public func markUnlocked(at date: Date = Date()) {
        unlockedAt = date
        lastActivityDate = date
    }

    public func markActivity(at date: Date = Date()) {
        lastActivityDate = date
    }

    public func clearSession() {
        unlockedAt = nil
    }

    /// Returns true when the vault has been inactive for at least the configured timeout.
    public func shouldAutoLock(now: Date = Date()) -> Bool {
        guard unlockedAt != nil else { return false }
        let timeout = timeoutProvider()
        guard timeout >= 0 else { return false }
        return now.timeIntervalSince(lastActivityDate) >= Double(timeout)
    }

    public func remainingGraceSeconds(now: Date = Date()) -> Int? {
        guard unlockedAt != nil else { return nil }
        let timeout = timeoutProvider()
        guard timeout >= 0 else { return nil }
        let elapsed = now.timeIntervalSince(lastActivityDate)
        return max(0, Int(ceil(Double(timeout) - elapsed)))
    }
}

/// QR / image decoding helper supporting multiple QR codes in a single image
/// (matching Aegis `QrCodeAnalyzer.java` and `QrDecodeTask.java`).
public enum MultiQRAnalyzer {
    /// Extracts all unique QR payload strings from raw image data.
    public static func decodeAllQRCodes(from imageData: Data) -> [String] {
        guard let image = UIImage(data: imageData) else { return [] }
        let results = QRCodeGenerator.decode(image: image)
        var seen = Set<String>()
        var unique: [String] = []
        for code in results where seen.insert(code).inserted {
            unique.append(code)
        }
        return unique
    }

    /// Parses decoded QR strings into vault entries, handling both single `otpauth://` URIs
    /// and multi-entry `otpauth-migration://` protobuf payloads.
    public static func entriesFromQRPayloads(_ payloads: [String]) -> (entries: [VaultEntry], errors: [String]) {
        var entries: [VaultEntry] = []
        var errors: [String] = []
        let assembler = MigrationBatchAssembler()
        var immediateExports: [GoogleAuthInfo.Export] = []

        for raw in payloads {
            switch DeepLinkRouter.route(raw) {
            case .otpAuth(let info):
                entries.append(VaultEntry(googleAuthInfo: info))
            case .migrationExport(let export):
                immediateExports.append(export)
                let status = assembler.add(export)
                if status.complete {
                    let batchEntries = assembler.assembledEntries(batchID: export.batchId)
                    entries.append(contentsOf: batchEntries.map { VaultEntry(googleAuthInfo: $0) })
                }
            case .unsupported(let reason):
                errors.append(reason)
            }
        }

        return (entries, errors)
    }
}
