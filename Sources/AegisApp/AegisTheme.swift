// SPDX-License-Identifier: GPL-3.0-only
//
// AegisTheme.swift
// AegisApp
//
// Design tokens, colors, typography, and color schemes for Aegis Authenticator iOS.

import SwiftUI
import AegisCore

public enum AegisTheme {
    // Brand palette matching Aegis Android Material theme
    public static let gold = Color(red: 245 / 255, green: 184 / 255, blue: 52 / 255)
    public static let navy = Color(red: 14 / 255, green: 27 / 255, blue: 51 / 255)
    public static let deepSurface = Color(red: 20 / 255, green: 26 / 255, blue: 38 / 255)
    public static let amoledBg = Color.black
    public static let cardLight = Color(red: 247 / 255, green: 249 / 255, blue: 252 / 255)
    public static let cardDark = Color(red: 26 / 255, green: 35 / 255, blue: 52 / 255)
    public static let cardAmoled = Color(red: 10 / 255, green: 12 / 255, blue: 16 / 255)

    public static let monogramColors: [Color] = [
        Color(red: 0.20, green: 0.45, blue: 0.85),
        Color(red: 0.86, green: 0.30, blue: 0.32),
        Color(red: 0.18, green: 0.65, blue: 0.45),
        Color(red: 0.88, green: 0.56, blue: 0.16),
        Color(red: 0.56, green: 0.32, blue: 0.80),
        Color(red: 0.15, green: 0.64, blue: 0.72),
        Color(red: 0.78, green: 0.34, blue: 0.58),
        Color(red: 0.45, green: 0.52, blue: 0.22)
    ]

    public static func monogramColor(for text: String) -> Color {
        var hash: UInt64 = 14695981039346656037
        for b in text.utf8 {
            hash ^= UInt64(b)
            hash = hash &* 1099511628211
        }
        return monogramColors[Int(hash % UInt64(monogramColors.count))]
    }

    public static func initial(for issuer: String, name: String) -> String {
        let source = issuer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? name.trimmingCharacters(in: .whitespacesAndNewlines)
            : issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = source.first else { return "?" }
        return String(first).uppercased()
    }

    public static func colorScheme(for theme: ThemePreference) -> ColorScheme? {
        switch theme {
        case .light: return .light
        case .dark, .amoled: return .dark
        case .system, .systemAmoled: return nil
        }
    }

    public static func isAmoled(for theme: ThemePreference, systemScheme: ColorScheme) -> Bool {
        switch theme {
        case .amoled: return true
        case .systemAmoled: return systemScheme == .dark
        default: return false
        }
    }
}

public struct AegisCardModifier: ViewModifier {
    let isAmoled: Bool
    let isHighlighted: Bool
    @Environment(\.colorScheme) private var colorScheme

    public func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(cardBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(isHighlighted ? AegisTheme.gold : Color.primary.opacity(0.08), lineWidth: isHighlighted ? 2 : 1)
            )
    }

    private var cardBackground: Color {
        if isAmoled {
            return colorScheme == .dark ? AegisTheme.cardAmoled : AegisTheme.cardLight
        }
        return colorScheme == .dark ? AegisTheme.cardDark : AegisTheme.cardLight
    }
}

public extension View {
    func aegisCard(isAmoled: Bool, highlighted: Bool = false) -> some View {
        modifier(AegisCardModifier(isAmoled: isAmoled, isHighlighted: highlighted))
    }
}
