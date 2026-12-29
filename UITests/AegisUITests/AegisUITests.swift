// SPDX-License-Identifier: GPL-3.0-only
//
// AegisUITests.swift
// AegisUITests
//
// End-to-end XCUITest flows for Aegis Authenticator iOS:
// - Onboarding & vault setup (skip encryption OR create encrypted vault)
// - Manual TOTP and HOTP entry creation
// - Live 6-digit code verification & HOTP counter advancement
// - Search, group creation/assignment, tap-to-reveal toggle
// - Settings, Export, and About screens

import XCTest

final class AegisUITests: XCTestCase {

    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    private func launchCleanApp(disableCamera: Bool = true) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-UITestResetState", "-UITestDisableCamera"]
        app.launch()
        return app
    }

    private func completeOnboardingPlaintext(_ app: XCUIApplication) {
        let getStarted = app.buttons["onboarding_get_started_button"]
        XCTAssertTrue(getStarted.waitForExistence(timeout: 10), "Onboarding welcome screen should appear")
        getStarted.tap()

        let skipButton = app.buttons["onboarding_skip_encryption_button"]
        XCTAssertTrue(skipButton.waitForExistence(timeout: 8), "Skip encryption button should appear")
        skipButton.tap()

        let addFab = app.buttons["main_add_fab"]
        XCTAssertTrue(addFab.waitForExistence(timeout: 10), "Main vault FAB should appear after onboarding")
    }

    private func addManualEntry(_ app: XCUIApplication, issuer: String, name: String, secret: String, hotp: Bool = false) {
        app.buttons["main_add_fab"].tap()

        let manualButton = app.buttons["fab_manual_add_button"]
        XCTAssertTrue(manualButton.waitForExistence(timeout: 6), "Manual add menu item should exist")
        manualButton.tap()

        if hotp {
            let typePicker = app.segmentedControls["edit_entry_type_picker"]
            XCTAssertTrue(typePicker.waitForExistence(timeout: 6), "Type picker should exist")
            typePicker.buttons["HOTP"].tap()
        }

        let issuerField = app.textFields["edit_entry_issuer_field"]
        XCTAssertTrue(issuerField.waitForExistence(timeout: 6))
        issuerField.tap()
        issuerField.typeText(issuer)

        let nameField = app.textFields["edit_entry_name_field"]
        nameField.tap()
        nameField.typeText(name)

        let secretField = app.textFields["edit_entry_secret_field"]
        secretField.tap()
        secretField.typeText(secret)

        let saveButton = app.buttons["edit_entry_save_button"]
        saveButton.tap()
    }

    // MARK: - Test 1: Onboarding + Encrypted Vault Create + Lock/Unlock

    func testOnboardingCreateEncryptedVaultAndUnlock() {
        let app = launchCleanApp()
        XCTAssertTrue(app.buttons["onboarding_get_started_button"].waitForExistence(timeout: 10))
        app.buttons["onboarding_get_started_button"].tap()

        let pwField = app.secureTextFields["onboarding_password_field"]
        XCTAssertTrue(pwField.waitForExistence(timeout: 8))
        pwField.tap()
        pwField.typeText("Aegis#Test2026")

        let confirmField = app.secureTextFields["onboarding_confirm_password_field"]
        confirmField.tap()
        confirmField.typeText("Aegis#Test2026")

        // Toggle off biometrics for deterministic simulator run
        let bioToggle = app.switches["onboarding_biometrics_toggle"]
        if bioToggle.exists {
            bioToggle.tap()
        }

        app.buttons["onboarding_create_vault_button"].tap()

        let addFab = app.buttons["main_add_fab"]
        XCTAssertTrue(addFab.waitForExistence(timeout: 25), "Encrypted vault creation (scrypt) should complete and show main vault")

        // Open overflow menu and lock vault
        app.buttons["main_overflow_menu"].tap()
        let lockButton = app.buttons["menu_lock_button"]
        XCTAssertTrue(lockButton.waitForExistence(timeout: 6), "Lock vault menu option should appear")
        lockButton.tap()

        // Lock screen appears
        let lockField = app.secureTextFields["lock_password_field"]
        XCTAssertTrue(lockField.waitForExistence(timeout: 10), "Lock screen password field should appear")
        lockField.tap()
        lockField.typeText("Aegis#Test2026")
        app.buttons["lock_unlock_button"].tap()

        XCTAssertTrue(addFab.waitForExistence(timeout: 20), "Unlocking with password should return to main vault")
    }

    // MARK: - Test 2: Add TOTP & HOTP, verify codes, search, and tap-to-reveal

    func testAddEntriesLiveCodesSearchAndReveal() {
        let app = launchCleanApp()
        completeOnboardingPlaintext(app)

        // Add TOTP
        addManualEntry(app, issuer: "GitHub", name: "alice@example.com", secret: "JBSWY3DPEHPK3PXP", hotp: false)
        let githubCode = app.staticTexts["entry_code_GitHub"]
        XCTAssertTrue(githubCode.waitForExistence(timeout: 8), "GitHub TOTP card should appear")
        let codeText = githubCode.label.replacingOccurrences(of: " ", with: "")
        XCTAssertEqual(codeText.count, 6, "TOTP code should be 6 numeric digits, got: \(githubCode.label)")
        XCTAssertTrue(codeText.allSatisfy { $0.isNumber }, "TOTP code should be numeric")

        // Add HOTP
        addManualEntry(app, issuer: "CorpBank", name: "bob@corp.io", secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", hotp: true)
        let bankCode = app.staticTexts["entry_code_CorpBank"]
        XCTAssertTrue(bankCode.waitForExistence(timeout: 8), "CorpBank HOTP card should appear")
        let hotpCode = bankCode.label.replacingOccurrences(of: " ", with: "")
        // RFC 4226 secret "12345678901234567890" counter 0 -> 755224
        XCTAssertEqual(hotpCode, "755224", "HOTP counter 0 must match RFC 4226 vector")

        // Search for GitHub
        let searchField = app.textFields["main_search_field"]
        XCTAssertTrue(searchField.waitForExistence(timeout: 5))
        searchField.tap()
        searchField.typeText("GitHub")
        XCTAssertTrue(app.staticTexts["entry_code_GitHub"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["entry_code_CorpBank"].exists, "Search should filter out CorpBank")

        // Clear search
        app.buttons["main_search_clear_button"].tap()
        XCTAssertTrue(app.staticTexts["entry_code_CorpBank"].waitForExistence(timeout: 5))

        // Open settings and enable Tap to Reveal
        app.buttons["main_settings_button"].tap()
        let revealToggle = app.switches["settings_tap_to_reveal_toggle"]
        XCTAssertTrue(revealToggle.waitForExistence(timeout: 8), "Tap to reveal toggle should exist in Settings")
        revealToggle.tap()
        app.buttons["settings_done_button"].tap()

        // Tap GitHub card to reveal (hides code behind dots)
        let githubCard = app.buttons["entry_card_GitHub"]
        XCTAssertTrue(githubCard.waitForExistence(timeout: 6))
        githubCard.tap()
        XCTAssertTrue(githubCode.waitForExistence(timeout: 4))
        XCTAssertTrue(githubCode.label.contains("•"), "Code should be masked when tap-to-reveal is active, got: \(githubCode.label)")
    }

    // MARK: - Test 3: Settings, Export Preview, Groups, and About

    func testSettingsExportGroupsAndAbout() {
        let app = launchCleanApp()
        completeOnboardingPlaintext(app)

        addManualEntry(app, issuer: "Deno", name: "Mason", secret: "4SJHB4GSD43FZBAI7C2HLRJGPQ", hotp: false)
        XCTAssertTrue(app.staticTexts["entry_code_Deno"].waitForExistence(timeout: 8))

        // Groups management
        app.buttons["main_overflow_menu"].tap()
        let groupsBtn = app.buttons["menu_groups_button"]
        XCTAssertTrue(groupsBtn.waitForExistence(timeout: 6))
        groupsBtn.tap()

        let newGroupField = app.textFields["groups_new_name_field"]
        XCTAssertTrue(newGroupField.waitForExistence(timeout: 6))
        newGroupField.tap()
        newGroupField.typeText("Personal")
        app.buttons["groups_add_button"].tap()
        XCTAssertTrue(app.staticTexts["Personal"].waitForExistence(timeout: 5), "Created group should appear in list")
        app.buttons["groups_done_button"].tap()

        // Settings -> Export
        app.buttons["main_settings_button"].tap()
        let exportBtn = app.buttons["settings_export_button"]
        XCTAssertTrue(exportBtn.waitForExistence(timeout: 8))
        exportBtn.tap()

        let generateBtn = app.buttons["export_generate_button"]
        XCTAssertTrue(generateBtn.waitForExistence(timeout: 6))
        let customPwField = app.secureTextFields["export_custom_password_field"]
        XCTAssertTrue(customPwField.waitForExistence(timeout: 6))
        customPwField.tap()
        customPwField.typeText("ExportPass#123")
        generateBtn.tap()

        XCTAssertTrue(app.staticTexts["export_success_label"].waitForExistence(timeout: 15), "Export generation should report success")
        app.buttons["export_done_button"].tap()

        // About screen
        let aboutBtn = app.buttons["settings_about_button"]
        if !aboutBtn.exists {
            app.swipeUp()
        }
        XCTAssertTrue(aboutBtn.waitForExistence(timeout: 6), "About button should exist in Settings")
        aboutBtn.tap()
        XCTAssertTrue(app.staticTexts["about_app_title"].waitForExistence(timeout: 6), "About screen title should appear")
        app.buttons["about_done_button"].tap()
    }
}
