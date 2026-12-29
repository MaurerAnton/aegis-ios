// SPDX-License-Identifier: GPL-3.0-only
//
// AegisCryptoUtilities.swift
// AegisCore
//
// Additional cryptographic utilities and formatting helpers matching Aegis Android internals:
// - Constant-time byte comparison
// - Secure memory zeroing helpers
// - Additional encoding edge cases (Base64 URL-safe, Base32 unpadded variants, Hex uppercase)
// - Entry display formatters, accessibility labels, vibration patterns, and issuer helper utilities

import Foundation

/// Constant-time comparison and buffer scrubbing utilities.
public enum SecureMemory {
    /// Compares two `Data` buffers without leaking byte-match position through timing.
    public static func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        let aBytes = [UInt8](a)
        let bBytes = [UInt8](b)
        for i in 0..<aBytes.count {
            diff |= aBytes[i] ^ bBytes[i]
        }
        return diff == 0
    }

    /// Overwrites a byte buffer with zero bytes (best effort in Swift).
    public static func zero(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                memset(base, 0, raw.count)
            }
        }
        data = Data(repeating: 0, count: 0)
    }
}

/// Additional binary encoding helpers (URL-safe Base64, hex uppercase, Base32 with padding).
public enum EncodingExtras {
    public static func encodeBase64URLSafe(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decodeBase64URLSafe(_ input: String) throws -> Data {
        var str = input
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = str.count % 4
        if remainder > 0 {
            str += String(repeating: "=", count: 4 - remainder)
        }
        return try Base64Codec.decode(str)
    }

    public static func encodeBase32Padded(_ data: Data) -> String {
        let raw = Base32.encode(data)
        let rem = raw.count % 8
        if rem == 0 { return raw }
        return raw + String(repeating: "=", count: 8 - rem)
    }

    public static func encodeHexUppercase(_ data: Data) -> String {
        Hex.encode(data).uppercased()
    }

    public static func decodeHexUppercase(_ input: String) throws -> Data {
        try Hex.decode(input)
    }
}

/// Vibration/haptic patterns matching Aegis `VibrationPatterns.java`.
public enum HapticPatterns {
    public enum Pattern: Equatable {
        case copyCode
        case copyCodeFailed
        case reveal
        case unlock
        case error
    }

    public static func description(for pattern: Pattern) -> String {
        switch pattern {
        case .copyCode: return "light impact"
        case .copyCodeFailed: return "rigid double pulse"
        case .reveal: return "soft impact"
        case .unlock: return "success notification"
        case .error: return "heavy error triple pulse"
        }
    }
}

/// Entry subtitle & display formatting helpers matching Aegis UI `EntryHolder` / `AccountNamePosition`.
public enum EntryDisplayFormatter {
    public static func primaryTitle(for entry: VaultEntry) -> String {
        let issuer = entry.issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = entry.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if issuer.isEmpty && name.isEmpty { return "Untitled" }
        return issuer.isEmpty ? name : issuer
    }

    public static func secondarySubtitle(
        for entry: VaultEntry,
        position: AccountNamePosition,
        showOnlyNecessary: Bool = false,
        otherEntries: [VaultEntry] = []
    ) -> String? {
        guard position != .hidden else { return nil }
        let name = entry.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name != entry.issuer else { return nil }
        if showOnlyNecessary && !otherEntries.isEmpty {
            let sharedIssuerCount = otherEntries.filter {
                $0.id != entry.id && $0.issuer.caseInsensitiveCompare(entry.issuer) == .orderedSame
            }.count
            if sharedIssuerCount == 0 {
                return nil
            }
        }
        return name
    }

    public static func accountEndSuffix(for entry: VaultEntry, position: AccountNamePosition) -> String {
        guard position == .end else { return "" }
        let name = entry.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name != entry.issuer else { return "" }
        return "(\(name))"
    }

    /// Formats code into groups according to `CodeGrouping`, preserving Steam 5-char output cleanly.
    public static func formattedCode(_ raw: String, entry: VaultEntry, grouping: CodeGrouping) -> String {
        if entry.info is SteamInfo {
            // Steam 5-char codes are typically displayed as a single 5-character token
            return raw
        }
        return grouping.format(raw)
    }

    /// Returns a human-readable countdown string ("30s", "12s", "Expired").
    public static func countdownText(secondsRemaining: Int) -> String {
        if secondsRemaining <= 0 { return "Expired" }
        return "\(secondsRemaining)s"
    }

    /// Returns a normalized progress ratio (0.0...1.0) for TOTP countdown rendering.
    public static func countdownProgress(secondsRemaining: Int, periodSeconds: Int, intervalFraction: Double = 0.0) -> Double {
        guard periodSeconds > 0 else { return 0 }
        let effective = max(0.0, Double(secondsRemaining) - max(0.0, min(0.99, intervalFraction)))
        return max(0.0, min(1.0, effective / Double(periodSeconds)))
    }

    /// Generates an accessibility label combining issuer, account, and code (or hidden state).
    public static func accessibilityLabel(
        for entry: VaultEntry,
        formattedCode: String?,
        revealed: Bool,
        secondsRemaining: Int,
        isTimeBased: Bool
    ) -> String {
        var parts: [String] = []
        parts.append(primaryTitle(for: entry))
        if !entry.name.isEmpty && entry.name != entry.issuer {
            parts.append(entry.name)
        }
        parts.append(entry.info.displayType)
        if revealed || formattedCode != nil, let code = formattedCode {
            let spoken = code.replacingOccurrences(of: " ", with: " ")
            parts.append("code \(spoken)")
        } else {
            parts.append("code hidden")
        }
        if isTimeBased {
            parts.append("\(secondsRemaining) seconds remaining")
        }
        return parts.joined(separator: ", ")
    }
}

/// Normalizes and compares issuers for icon matching and sorting matching Aegis comparators.
public enum IssuerNormalizer {
    public static func normalizedKey(_ issuer: String) -> String {
        issuer
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .folding(options: [.diacriticInsensitive, .caseInsensitive, .widthInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    }

    public static func compareIssuers(_ a: String, _ b: String) -> ComparisonResult {
        normalizedKey(a).compare(normalizedKey(b))
    }

    public static func compareAccountNames(_ a: String, _ b: String) -> ComparisonResult {
        normalizedKey(a).compare(normalizedKey(b))
    }

    /// Extracts default issuer and account from an unsanitized label like `"GitHub:alice@example.com"`.
    public static func splitLabel(_ label: String) -> (issuer: String, accountName: String) {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colonIdx = trimmed.firstIndex(of: ":") else {
            return ("", trimmed)
        }
        let issuer = String(trimmed[..<colonIdx]).trimmingCharacters(in: .whitespaces)
        let account = String(trimmed[trimmed.index(after: colonIdx)...]).trimmingCharacters(in: .whitespaces)
        return (issuer, account)
    }
}

/// Resolves effective color scheme and ensures contrast ratios for monograms.
public enum ContrastHelper {
    public static func perceivedLuminance(red: Double, green: Double, blue: Double) -> Double {
        0.299 * red + 0.587 * green + 0.114 * blue
    }

    public static func contrastForeground(isDarkBackground: Bool) -> String {
        isDarkBackground ? "#FFFFFF" : "#0E1B33"
    }
}
