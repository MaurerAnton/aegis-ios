// SPDX-License-Identifier: GPL-3.0-only
//
// FixtureLoader.swift
// AegisTests
//
// Loads copied upstream Aegis test fixtures from the test bundle resource directory.

import Foundation
import XCTest
@testable import AegisCore

enum FixtureLoader {
    static func url(for name: String) throws -> URL {
        let fileName = (name as NSString).deletingPathExtension
        let ext = (name as NSString).pathExtension
        let currentBundle = Bundle(for: BundleToken.self)
        if let found = currentBundle.url(forResource: fileName, withExtension: ext, subdirectory: "Fixtures") {
            return found
        }
        if let found = currentBundle.url(forResource: fileName, withExtension: ext) {
            return found
        }
        // Fallback relative to source tree when SwiftPM or direct bundle lacks folder structure
        let sourceDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures")
        let direct = sourceDir.appendingPathComponent(name)
        if FileManager.default.fileExists(atPath: direct.path) {
            return direct
        }
        throw NSError(domain: "AegisTests", code: 404, userInfo: [NSLocalizedDescriptionKey: "Missing fixture: \(name) at \(direct.path)"])
    }

    static func data(for name: String) throws -> Data {
        try Data(contentsOf: try url(for: name))
    }

    static func vectorEntries() -> [VaultEntry] {
        do {
            return [
                VaultEntry(info: try TotpInfo(secret: try Base32.decode("4SJHB4GSD43FZBAI7C2HLRJGPQ")), name: "Mason", issuer: "Deno"),
                VaultEntry(info: try TotpInfo(secret: try Base32.decode("5OM4WOOGPLQEF6UGN3CPEOOLWU"), algorithm: "SHA256", digits: 7, period: 20), name: "James", issuer: "SPDX"),
                VaultEntry(info: try TotpInfo(secret: try Base32.decode("7ELGJSGXNCCTV3O6LKJWYFV2RA"), algorithm: "SHA512", digits: 8, period: 50), name: "Elijah", issuer: "Airbnb"),
                VaultEntry(info: try HotpInfo(secret: try Base32.decode("YOOMIXWS5GN6RTBPUFFWKTW5M4"), algorithm: "SHA1", digits: 6, counter: 1), name: "James", issuer: "Issuu"),
                VaultEntry(info: try HotpInfo(secret: try Base32.decode("KUVJJOM753IHTNDSZVCNKL7GII"), algorithm: "SHA256", digits: 7, counter: 50), name: "Benjamin", issuer: "Air Canada"),
                VaultEntry(info: try HotpInfo(secret: try Base32.decode("5VAML3X35THCEBVRLV24CGBKOY"), algorithm: "SHA512", digits: 8, counter: 10300), name: "Mason", issuer: "WWE"),
                VaultEntry(info: try SteamInfo(secret: try Base32.decode("JRZCL47CMXVOQMNPZR2F7J4RGI"), algorithm: "SHA1", digits: 5, period: 30), name: "Sophia", issuer: "Boeing"),
                VaultEntry(info: try TotpInfo(secret: try Base32.decode("BMGRXPGFARQQF4GMT25JATL2VYLAHDBI"), algorithm: "SHA1", digits: 8, period: 30), name: "US-2211-2050-3346", issuer: "Battle.net")
            ]
        } catch {
            fatalError("Failed to construct FixtureLoader.vectorEntries(): \(error)")
        }
    }
}

private final class BundleToken {}
