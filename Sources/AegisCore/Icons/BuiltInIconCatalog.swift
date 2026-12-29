// SPDX-License-Identifier: GPL-3.0-only
//
// BuiltInIconCatalog.swift
// AegisCore
//
// Built-in Aegis icon metadata and SVG vector generator matching Aegis Android's
// default icon suggestion experience (fallback to bundled/catalog SVG icons when
// user has not installed external icon packs).

import Foundation

/// Built-in icon entry with issuer aliases and SVG badge generator.
public struct BuiltInIconDefinition: Identifiable, Equatable, Hashable {
    public let id: String
    public let issuer: String
    public let aliases: [String]
    public let category: String
    public let brandColorHex: String
    public let symbolGlyph: String

    public init(id: String, issuer: String, aliases: [String], category: String, brandColorHex: String, symbolGlyph: String) {
        self.id = id
        self.issuer = issuer
        self.aliases = aliases
        self.category = category
        self.brandColorHex = brandColorHex
        self.symbolGlyph = symbolGlyph
    }

    public func matches(issuer query: String) -> Int {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return 0 }
        if issuer.lowercased() == q { return 3 }
        if issuer.lowercased().contains(q) || q.contains(issuer.lowercased()) { return 2 }
        for alias in aliases {
            let a = alias.lowercased()
            if a == q { return 2 }
            if a.contains(q) || q.contains(a) { return 1 }
        }
        return 0
    }

    /// Generates a compact valid SVG document representing this built-in issuer icon.
    public func generateSVG() -> Data {
        let initial = String(issuer.prefix(2)).uppercased()
        let svg = """
        <svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">
          <rect width="128" height="128" rx="28" fill="#\(brandColorHex)"/>
          <text x="64" y="80" font-family="Helvetica,Arial,sans-serif" font-size="48" font-weight="700" text-anchor="middle" fill="#FFFFFF">\(initial)</text>
        </svg>
        """
        return Data(svg.utf8)
    }

    public func generateIcon() -> VaultEntryIcon {
        VaultEntryIcon(bytes: generateSVG(), type: .svg)
    }
}

/// Catalog of built-in Aegis issuer icons supporting global search and issuer suggestion.
public enum BuiltInIconCatalog {
    public static let definitions: [BuiltInIconDefinition] = [
        BuiltInIconDefinition(id: "github", issuer: "GitHub", aliases: ["github.com", "gh"], category: "Development", brandColorHex: "24292F", symbolGlyph: "swift"),
        BuiltInIconDefinition(id: "gitlab", issuer: "GitLab", aliases: ["gitlab.com"], category: "Development", brandColorHex: "FC6D26", symbolGlyph: "hammer"),
        BuiltInIconDefinition(id: "bitbucket", issuer: "Bitbucket", aliases: ["bitbucket.org"], category: "Development", brandColorHex: "0052CC", symbolGlyph: "tray"),
        BuiltInIconDefinition(id: "google", issuer: "Google", aliases: ["google.com", "gmail", "googlemail"], category: "Cloud", brandColorHex: "4285F4", symbolGlyph: "globe"),
        BuiltInIconDefinition(id: "microsoft", issuer: "Microsoft", aliases: ["microsoft.com", "outlook", "office365", "live.com"], category: "Cloud", brandColorHex: "0078D4", symbolGlyph: "square.grid.2x2"),
        BuiltInIconDefinition(id: "azure", issuer: "Azure", aliases: ["azure", "microsoft azure"], category: "Cloud", brandColorHex: "0078D4", symbolGlyph: "cloud"),
        BuiltInIconDefinition(id: "aws", issuer: "AWS", aliases: ["amazon web services", "amazonaws.com", "aws.amazon.com"], category: "Cloud", brandColorHex: "FF9900", symbolGlyph: "cloud.fill"),
        BuiltInIconDefinition(id: "cloudflare", issuer: "Cloudflare", aliases: ["cloudflare.com", "dash.cloudflare.com"], category: "Cloud", brandColorHex: "F38020", symbolGlyph: "network"),
        BuiltInIconDefinition(id: "digitalocean", issuer: "DigitalOcean", aliases: ["digitalocean.com"], category: "Cloud", brandColorHex: "0080FF", symbolGlyph: "drop.fill"),
        BuiltInIconDefinition(id: "linode", issuer: "Akamai / Linode", aliases: ["linode", "linode.com", "akamai"], category: "Cloud", brandColorHex: "00A95C", symbolGlyph: "server.rack"),
        BuiltInIconDefinition(id: "heroku", issuer: "Heroku", aliases: ["heroku.com"], category: "Cloud", brandColorHex: "430098", symbolGlyph: "square.stack.3d.up"),
        BuiltInIconDefinition(id: "vercel", issuer: "Vercel", aliases: ["vercel.com"], category: "Cloud", brandColorHex: "111111", symbolGlyph: "triangle"),
        BuiltInIconDefinition(id: "netlify", issuer: "Netlify", aliases: ["netlify.com"], category: "Cloud", brandColorHex: "00C7B7", symbolGlyph: "bolt"),
        BuiltInIconDefinition(id: "dropbox", issuer: "Dropbox", aliases: ["dropbox.com"], category: "Productivity", brandColorHex: "0061FF", symbolGlyph: "shippingbox"),
        BuiltInIconDefinition(id: "box", issuer: "Box", aliases: ["box.com"], category: "Productivity", brandColorHex: "0061D5", symbolGlyph: "cube"),
        BuiltInIconDefinition(id: "notion", issuer: "Notion", aliases: ["notion.so"], category: "Productivity", brandColorHex: "111111", symbolGlyph: "doc.text"),
        BuiltInIconDefinition(id: "slack", issuer: "Slack", aliases: ["slack.com", "slack workspace"], category: "Productivity", brandColorHex: "4A154B", symbolGlyph: "number"),
        BuiltInIconDefinition(id: "discord", issuer: "Discord", aliases: ["discord.com"], category: "Gaming", brandColorHex: "5865F2", symbolGlyph: "bubble.left.and.bubble.right"),
        BuiltInIconDefinition(id: "steam", issuer: "Steam", aliases: ["steampowered", "steamcommunity", "valve"], category: "Gaming", brandColorHex: "1B2838", symbolGlyph: "gamecontroller"),
        BuiltInIconDefinition(id: "epicgames", issuer: "Epic Games", aliases: ["epicgames.com", "fortnite"], category: "Gaming", brandColorHex: "313131", symbolGlyph: "gamecontroller.fill"),
        BuiltInIconDefinition(id: "battle.net", issuer: "Battle.net", aliases: ["blizzard", "blizzard.com", "battlenet"], category: "Gaming", brandColorHex: "148EFF", symbolGlyph: "shield"),
        BuiltInIconDefinition(id: "ubisoft", issuer: "Ubisoft", aliases: ["ubisoft.com", "uplay"], category: "Gaming", brandColorHex: "000000", symbolGlyph: "gamecontroller"),
        BuiltInIconDefinition(id: "riotgames", issuer: "Riot Games", aliases: ["riotgames.com", "riot"], category: "Gaming", brandColorHex: "D32936", symbolGlyph: "flame"),
        BuiltInIconDefinition(id: "nintendo", issuer: "Nintendo", aliases: ["nintendo.com"], category: "Gaming", brandColorHex: "E60012", symbolGlyph: "gamecontroller"),
        BuiltInIconDefinition(id: "ea", issuer: "EA", aliases: ["ea.com", "origin", "electronic arts"], category: "Gaming", brandColorHex: "FF4747", symbolGlyph: "gamecontroller"),
        BuiltInIconDefinition(id: "playstation", issuer: "PlayStation", aliases: ["playstation.com", "psn"], category: "Gaming", brandColorHex: "003791", symbolGlyph: "gamecontroller"),
        BuiltInIconDefinition(id: "xbox", issuer: "Xbox", aliases: ["xbox.com", "microsoft xbox"], category: "Gaming", brandColorHex: "107C10", symbolGlyph: "gamecontroller"),
        BuiltInIconDefinition(id: "binance", issuer: "Binance", aliases: ["binance.com"], category: "Finance", brandColorHex: "F0B90B", symbolGlyph: "bitcoinsign.circle"),
        BuiltInIconDefinition(id: "coinbase", issuer: "Coinbase", aliases: ["coinbase.com"], category: "Finance", brandColorHex: "0052FF", symbolGlyph: "c.circle"),
        BuiltInIconDefinition(id: "kraken", issuer: "Kraken", aliases: ["kraken.com"], category: "Finance", brandColorHex: "5741D9", symbolGlyph: "sailboat"),
        BuiltInIconDefinition(id: "bitfinex", issuer: "Bitfinex", aliases: ["bitfinex.com"], category: "Finance", brandColorHex: "16B157", symbolGlyph: "chart.line.uptrend.xyaxis"),
        BuiltInIconDefinition(id: "paypal", issuer: "PayPal", aliases: ["paypal.com"], category: "Finance", brandColorHex: "00457C", symbolGlyph: "dollarsign.circle"),
        BuiltInIconDefinition(id: "stripe", issuer: "Stripe", aliases: ["stripe.com"], category: "Finance", brandColorHex: "635BFF", symbolGlyph: "creditcard"),
        BuiltInIconDefinition(id: "wise", issuer: "Wise", aliases: ["wise.com", "transferwise"], category: "Finance", brandColorHex: "9FE870", symbolGlyph: "arrow.left.arrow.right.circle"),
        BuiltInIconDefinition(id: "revolut", issuer: "Revolut", aliases: ["revolut.com"], category: "Finance", brandColorHex: "000000", symbolGlyph: "creditcard.fill"),
        BuiltInIconDefinition(id: "n26", issuer: "N26", aliases: ["n26.com"], category: "Finance", brandColorHex: "48ACF0", symbolGlyph: "banknote"),
        BuiltInIconDefinition(id: "proton", issuer: "Proton", aliases: ["protonmail", "proton.me", "protonvpn"], category: "Email", brandColorHex: "6D4AFF", symbolGlyph: "envelope.shield"),
        BuiltInIconDefinition(id: "fastmail", issuer: "Fastmail", aliases: ["fastmail.com"], category: "Email", brandColorHex: "0067C5", symbolGlyph: "envelope"),
        BuiltInIconDefinition(id: "mailgun", issuer: "Mailgun", aliases: ["mailgun.com"], category: "Email", brandColorHex: "E63946", symbolGlyph: "envelope.fill"),
        BuiltInIconDefinition(id: "zoho", issuer: "Zoho", aliases: ["zoho.com", "zohomail"], category: "Email", brandColorHex: "E42527", symbolGlyph: "mail"),
        BuiltInIconDefinition(id: "yahoo", issuer: "Yahoo", aliases: ["yahoo.com", "ymail"], category: "Email", brandColorHex: "6001D2", symbolGlyph: "envelope.badge"),
        BuiltInIconDefinition(id: "yandex", issuer: "Yandex", aliases: ["yandex.com", "ya.ru"], category: "Email", brandColorHex: "FC3F1D", symbolGlyph: "y.circle"),
        BuiltInIconDefinition(id: "apple", issuer: "Apple", aliases: ["icloud", "apple.com", "icloud.com"], category: "Cloud", brandColorHex: "555555", symbolGlyph: "applelogo"),
        BuiltInIconDefinition(id: "1password", issuer: "1Password", aliases: ["1password.com"], category: "Security", brandColorHex: "0572EC", symbolGlyph: "key"),
        BuiltInIconDefinition(id: "bitwarden", issuer: "Bitwarden", aliases: ["bitwarden.com"], category: "Security", brandColorHex: "175DDC", symbolGlyph: "lock.shield"),
        BuiltInIconDefinition(id: "dashlane", issuer: "Dashlane", aliases: ["dashlane.com"], category: "Security", brandColorHex: "0E353D", symbolGlyph: "lock"),
        BuiltInIconDefinition(id: "nordpass", issuer: "NordPass", aliases: ["nordpass.com", "nordvpn"], category: "Security", brandColorHex: "4687FF", symbolGlyph: "shield.lefthalf.filled"),
        BuiltInIconDefinition(id: "cloudflare-access", issuer: "Cloudflare Access", aliases: ["cfaccess"], category: "Security", brandColorHex: "F38020", symbolGlyph: "lock.fill"),
        BuiltInIconDefinition(id: "okta", issuer: "Okta", aliases: ["okta.com"], category: "Security", brandColorHex: "007DC1", symbolGlyph: "person.badge.key"),
        BuiltInIconDefinition(id: "auth0", issuer: "Auth0", aliases: ["auth0.com"], category: "Security", brandColorHex: "EB5424", symbolGlyph: "person.badge.shield.checkmark"),
        BuiltInIconDefinition(id: "facebook", issuer: "Facebook", aliases: ["facebook.com", "meta"], category: "Social", brandColorHex: "1877F2", symbolGlyph: "f.circle"),
        BuiltInIconDefinition(id: "instagram", issuer: "Instagram", aliases: ["instagram.com"], category: "Social", brandColorHex: "E4405F", symbolGlyph: "camera"),
        BuiltInIconDefinition(id: "twitter", issuer: "X (Twitter)", aliases: ["twitter", "twitter.com", "x.com"], category: "Social", brandColorHex: "000000", symbolGlyph: "xmark.circle"),
        BuiltInIconDefinition(id: "reddit", issuer: "Reddit", aliases: ["reddit.com"], category: "Social", brandColorHex: "FF4500", symbolGlyph: "flame.fill"),
        BuiltInIconDefinition(id: "twitch", issuer: "Twitch", aliases: ["twitch.tv"], category: "Social", brandColorHex: "9146FF", symbolGlyph: "play.tv"),
        BuiltInIconDefinition(id: "linkedin", issuer: "LinkedIn", aliases: ["linkedin.com"], category: "Social", brandColorHex: "0A66C2", symbolGlyph: "briefcase"),
        BuiltInIconDefinition(id: "telegram", issuer: "Telegram", aliases: ["telegram.org"], category: "Social", brandColorHex: "26A5E4", symbolGlyph: "paperplane"),
        BuiltInIconDefinition(id: "whatsapp", issuer: "WhatsApp", aliases: ["whatsapp.com"], category: "Social", brandColorHex: "25D366", symbolGlyph: "phone.bubble"),
        BuiltInIconDefinition(id: "signal", issuer: "Signal", aliases: ["signal.org"], category: "Social", brandColorHex: "3A76F0", symbolGlyph: "lock.bubble"),
        BuiltInIconDefinition(id: "matrix", issuer: "Matrix", aliases: ["matrix.org", "element.io"], category: "Social", brandColorHex: "0DBD8B", symbolGlyph: "square.grid.3x3"),
        BuiltInIconDefinition(id: "nvidia", issuer: "NVIDIA", aliases: ["nvidia.com", "geforce"], category: "Hardware", brandColorHex: "76B900", symbolGlyph: "cpu"),
        BuiltInIconDefinition(id: "intel", issuer: "Intel", aliases: ["intel.com"], category: "Hardware", brandColorHex: "0068B5", symbolGlyph: "cpu.fill"),
        BuiltInIconDefinition(id: "amd", issuer: "AMD", aliases: ["amd.com"], category: "Hardware", brandColorHex: "ED1C24", symbolGlyph: "memorychip"),
        BuiltInIconDefinition(id: "synology", issuer: "Synology", aliases: ["synology.com"], category: "Hardware", brandColorHex: "B5B5B6", symbolGlyph: "externaldrive.connected.to.line.below"),
        BuiltInIconDefinition(id: "qnap", issuer: "QNAP", aliases: ["qnap.com"], category: "Hardware", brandColorHex: "007AC2", symbolGlyph: "externaldrive"),
        BuiltInIconDefinition(id: "tp-link", issuer: "TP-Link", aliases: ["tp-link.com", "tplink"], category: "Network", brandColorHex: "4ACBD6", symbolGlyph: "wifi.router"),
        BuiltInIconDefinition(id: "ubiquiti", issuer: "Ubiquiti", aliases: ["ui.com", "unifi", "ubiquiti.com"], category: "Network", brandColorHex: "0559C9", symbolGlyph: "wifi"),
        BuiltInIconDefinition(id: "vpn", issuer: "VPN", aliases: ["openvpn", "wireguard", "expressvpn", "mullvad"], category: "Network", brandColorHex: "2F4B7C", symbolGlyph: "lock.wifi"),
        BuiltInIconDefinition(id: "university", issuer: "University", aliases: ["uni", "edu", "campus", "school"], category: "Education", brandColorHex: "5B3A8E", symbolGlyph: "graduationcap"),
        BuiltInIconDefinition(id: "deno", issuer: "Deno", aliases: ["deno.com", "deno.land"], category: "Development", brandColorHex: "000000", symbolGlyph: "terminal"),
        BuiltInIconDefinition(id: "spdx", issuer: "SPDX", aliases: ["spdx.org"], category: "Development", brandColorHex: "2E6DA4", symbolGlyph: "checkmark.seal"),
        BuiltInIconDefinition(id: "airbnb", issuer: "Airbnb", aliases: ["airbnb.com"], category: "Travel", brandColorHex: "FF5A5F", symbolGlyph: "house"),
        BuiltInIconDefinition(id: "issuu", issuer: "Issuu", aliases: ["issuu.com"], category: "Publishing", brandColorHex: "F36D5D", symbolGlyph: "book"),
        BuiltInIconDefinition(id: "aircanada", issuer: "Air Canada", aliases: ["aircanada.com"], category: "Travel", brandColorHex: "D22630", symbolGlyph: "airplane"),
        BuiltInIconDefinition(id: "wwe", issuer: "WWE", aliases: ["wwe.com"], category: "Entertainment", brandColorHex: "D7182A", symbolGlyph: "star"),
        BuiltInIconDefinition(id: "boeing", issuer: "Boeing", aliases: ["boeing.com"], category: "Travel", brandColorHex: "0033A0", symbolGlyph: "airplane.circle"),
        BuiltInIconDefinition(id: "spotify", issuer: "Spotify", aliases: ["spotify.com"], category: "Entertainment", brandColorHex: "1DB954", symbolGlyph: "music.note"),
        BuiltInIconDefinition(id: "netflix", issuer: "Netflix", aliases: ["netflix.com"], category: "Entertainment", brandColorHex: "E50914", symbolGlyph: "play.rectangle"),
        BuiltInIconDefinition(id: "youtube", issuer: "YouTube", aliases: ["youtube.com", "google youtube"], category: "Entertainment", brandColorHex: "FF0000", symbolGlyph: "play.rectangle.fill"),
        BuiltInIconDefinition(id: "shopify", issuer: "Shopify", aliases: ["shopify.com"], category: "Shopping", brandColorHex: "7AB55C", symbolGlyph: "bag"),
        BuiltInIconDefinition(id: "amazon", issuer: "Amazon", aliases: ["amazon.com", "amzn"], category: "Shopping", brandColorHex: "FF9900", symbolGlyph: "cart"),
        BuiltInIconDefinition(id: "ebay", issuer: "eBay", aliases: ["ebay.com"], category: "Shopping", brandColorHex: "E53238", symbolGlyph: "tag"),
        BuiltInIconDefinition(id: "etsy", issuer: "Etsy", aliases: ["etsy.com"], category: "Shopping", brandColorHex: "F1641E", symbolGlyph: "bag.fill"),
        BuiltInIconDefinition(id: "deutschebahn", issuer: "Deutsche Bahn", aliases: ["bahn", "db.de"], category: "Travel", brandColorHex: "F01414", symbolGlyph: "tram"),
        BuiltInIconDefinition(id: "fedex", issuer: "FedEx", aliases: ["fedex.com"], category: "Shipping", brandColorHex: "4D148C", symbolGlyph: "shippingbox.fill"),
        BuiltInIconDefinition(id: "ups", issuer: "UPS", aliases: ["ups.com"], category: "Shipping", brandColorHex: "351C15", symbolGlyph: "shippingbox.circle"),
        BuiltInIconDefinition(id: "dhl", issuer: "DHL", aliases: ["dhl.com"], category: "Shipping", brandColorHex: "FFCC00", symbolGlyph: "box.truck"),
        BuiltInIconDefinition(id: "router", issuer: "Router", aliases: ["nas", "home", "server"], category: "Network", brandColorHex: "3C4E68", symbolGlyph: "externaldrive.badge.wifi")
    ]

    /// Suggests best matching built-in definitions for an issuer name, ranked by match score.
    public static func suggest(for issuer: String) -> [BuiltInIconDefinition] {
        let trimmed = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        return definitions
            .compactMap { def -> (BuiltInIconDefinition, Int)? in
                let score = def.matches(issuer: trimmed)
                return score > 0 ? (def, score) : nil
            }
            .sorted { $0.1 > $1.1 }
            .map { $0.0 }
    }

    /// Resolves an SVG icon for an issuer if a built-in match exists.
    public static func builtInIcon(for issuer: String) -> VaultEntryIcon? {
        guard let best = suggest(for: issuer).first else { return nil }
        return best.generateIcon()
    }

    /// Lists all unique categories available in the built-in catalog.
    public static var categories: [String] {
        Array(Set(definitions.map { $0.category })).sorted()
    }
}
