<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Parity Matrix — Aegis Authenticator (Android) to Aegis Authenticator (iOS)

Upstream repository: `beemdevelopment/Aegis` @ commit `d5b5246efee1fa2c0cf2466e3df87a4f8b33a2f8`
License: `GPL-3.0-only` -> `GPL-3.0-only`

## 1. Cryptography & Encoding

| Upstream Java | iOS Swift | Status |
| --- | --- | --- |
| `crypto/bc/Salsa20Engine.java` | `AegisCore/Crypto/SCrypt.swift` (`Salsa20Engine`) | Ported (full Salsa20/8 & 20 rounds) |
| `crypto/bc/SCrypt.java` | `AegisCore/Crypto/SCrypt.swift` (`SCrypt`, `blockMix`, `smix`, `mfCrypt`) | Ported & verified on RFC 7914 vectors up to N=2^20 |
| `crypto/CryptoUtils.java` | `AegisCore/Crypto/CryptoPrimitives.swift` (`CryptoUtils`, `CryptoHelpers`) | Ported (AES-256-GCM via CryptoKit, PBKDF2, AES-CBC/ECB/CTR, SHA-256, MD5) |
| `crypto/MasterKey.java` | `AegisCore/Crypto/CryptoPrimitives.swift` (`MasterKey`) | Ported |
| `crypto/CryptParameters.java` | `AegisCore/Crypto/CryptoPrimitives.swift` (`CryptParameters`) | Ported |
| `crypto/CryptResult.java` | `AegisCore/Crypto/CryptoPrimitives.swift` (`CryptResult`) | Ported |
| `crypto/SCryptParameters.java` | `AegisCore/Crypto/CryptoPrimitives.swift` (`SCryptParameters`) | Ported |
| `ui/tasks/Argon2Task.java` (BouncyCastle Argon2id/i/d) | `AegisCore/Crypto/Argon2.swift` (`Argon2`, `Blake2b`) | Ported pure-Swift RFC 9106 |
| `encoding/Base32.java` | `AegisCore/Encoding/Encoding.swift` (`Base32`) | Ported |
| `encoding/Base64.java` | `AegisCore/Encoding/Encoding.swift` (`Base64Codec`) | Ported |
| `encoding/Hex.java` | `AegisCore/Encoding/Encoding.swift` (`Hex`) | Ported |

## 2. OTP Engines & URI Codec

| Upstream Java | iOS Swift | Status |
| --- | --- | --- |
| `crypto/otp/OTP.java` | `AegisCore/OTP/OTPCore.swift` (`OTP`) | Ported (numeric + Steam alphabet) |
| `crypto/otp/HOTP.java` | `AegisCore/OTP/OTPCore.swift` (`HOTP`) | Ported & RFC 4226 verified |
| `crypto/otp/TOTP.java` | `AegisCore/OTP/OTPCore.swift` (`TOTP`) | Ported & RFC 6238 SHA1/256/512 verified |
| `crypto/otp/MOTP.java` | `AegisCore/OTP/OTPCore.swift` (`MOTP`) | Ported & verified against upstream vectors |
| `crypto/otp/YAOTP.java` | `AegisCore/OTP/OTPCore.swift` (`YAOTP`) | Ported & verified against all 5 upstream vectors |
| `otp/OtpInfo.java` | `AegisCore/OTP/OtpInfo.swift` (`OtpInfo`) | Ported |
| `otp/TotpInfo.java` | `AegisCore/OTP/OtpInfo.swift` (`TotpInfo`) | Ported |
| `otp/HotpInfo.java` | `AegisCore/OTP/OtpInfo.swift` (`HotpInfo`) | Ported |
| `otp/SteamInfo.java` | `AegisCore/OTP/OtpInfo.swift` (`SteamInfo`) | Ported |
| `otp/MotpInfo.java` | `AegisCore/OTP/OtpInfo.swift` (`MotpInfo`) | Ported |
| `otp/YandexInfo.java` | `AegisCore/OTP/OtpInfo.swift` (`YandexInfo`, BCH checksum `validateSecret`) | Ported |
| `otp/GoogleAuthInfo.java` | `AegisCore/OTP/GoogleAuthInfo.swift` (`GoogleAuthInfo`, `Export`) | Ported (`otpauth://`, `motp://`, `otpauth-migration://`) |
| `proto/google_auth.proto` (protobuf-javalite) | `AegisCore/OTP/GoogleAuthInfo.swift` (`GoogleAuthProtos` manual proto3 wire codec) | Ported zero-dependency wire codec |

## 3. Vault, Slots, Repository & Backups

| Upstream Java | iOS Swift | Status |
| --- | --- | --- |
| `vault/Vault.java` | `AegisCore/Vault/VaultModels.swift` (`Vault`) | Ported (v1/v2/v3 + group migration) |
| `vault/VaultEntry.java` | `AegisCore/Vault/VaultModels.swift` (`VaultEntry`) | Ported |
| `vault/VaultGroup.java` | `AegisCore/Vault/VaultModels.swift` (`VaultGroup`) | Ported |
| `vault/VaultEntryIcon.java` | `AegisCore/Vault/VaultModels.swift` (`VaultEntryIcon`, `IconType`) | Ported |
| `vault/VaultFile.java` | `AegisCore/Vault/VaultModels.swift` (`VaultFile`, `VaultFile.Header`) | Ported |
| `vault/VaultFileCredentials.java` | `AegisCore/Vault/VaultModels.swift` (`VaultFileCredentials`) | Ported |
| `vault/slots/Slot.java`, `RawSlot`, `PasswordSlot`, `BiometricSlot`, `SlotList` | `AegisCore/Vault/VaultModels.swift` | Ported (verified on real `aegis_encrypted.json`) |
| `vault/VaultRepository.java` | `AegisCore/Vault/VaultRepository.swift` (`VaultRepository`) | Ported |
| `vault/VaultHtmlExporter.java` | `AegisCore/Vault/VaultRepository.swift` (`VaultHtmlExporter`) + `RichHtmlExportBuilder` | Ported |
| `vault/VaultBackupManager.java` | `AegisCore/Vault/VaultRepository.swift` (`VaultBackupManager`, `FileInfo`) | Ported |
| `database/AuditLogEntry.java`, `AuditLogRepository.java`, `EventType.java` | `AegisCore/Vault/VaultRepository.swift` (`AuditLogEntry`, `AuditLogRepository`, `AuditLogEventType`) | Ported (JSON-file persisted) |
| `util/UUIDMap.java` | `AegisCore/Vault/VaultModels.swift` (`UUIDMap`) | Ported |
| `crypto/KeyStoreHandle.java` & `helpers/BiometricSlotInitializer.java` | `AegisCore/Security/SecurityServices.swift` (`BiometricSlotInitializer`) + `KeychainHelper` | Ported |
| `ui/PanicResponderActivity.java` | `AegisCore/Vault/VaultQueryAndTransfer.swift` (`PanicTriggerService`) | Ported |

## 4. Importers (All 19 Formats)

| Upstream Importer | iOS Swift (`AegisCore/Importers/`) | Upstream Fixture Verified |
| --- | --- | --- |
| `GoogleAuthUriImporter` | `DatabaseImporter.swift` (`GoogleAuthUriImporter`) | `plain.uris` |
| `AegisImporter` | `DatabaseImporter.swift` (`AegisImporter`) | `aegis_plain.json`, `aegis_encrypted.json` |
| `EnteAuthImporter` | `DatabaseImporter.swift` (`EnteAuthImporter`) | `ente_auth.uris` |
| `WinAuthImporter` | `DatabaseImporter.swift` (`WinAuthImporter`) | `plain.uris` |
| `BitwardenImporter` | `DatabaseImporter.swift` (`BitwardenImporter`) | `bitwarden.json`, `bitwarden.csv` |
| `SteamImporter` | `DatabaseImporter.swift` (`SteamImporter`) | `steam.json`, `steam_old.json` |
| `DuoImporter` | `DatabaseImporter.swift` (`DuoImporter`) | `duo.json` |
| `BattleNetImporter` | `DatabaseImporter.swift` (`BattleNetImporter`) | `battle_net_authenticator.xml` |
| `ProtonAuthenticatorImporter` | `DatabaseImporter.swift` (`ProtonAuthenticatorImporter`) | `proton_authenticator.json`, `proton_authenticator_encrypted.json` |
| `GoogleAuthImporter` | `DatabaseImporter.swift` (`GoogleAuthImporter`) | `google_authenticator.sqlite` |
| `MicrosoftAuthImporter` | `DatabaseImporter.swift` (`MicrosoftAuthImporter`) | `microsoft_authenticator.sqlite` |
| `AndOtpImporter` | `ImportersExtended.swift` (`AndOtpImporter`) | `andotp_plain.json`, `andotp_encrypted.bin`, `andotp_encrypted_old.bin` |
| `TwoFASImporter` | `ImportersExtended.swift` (`TwoFASImporter`) | `2fas_authenticator*.json/.2fas` (v1–v4 plain & encrypted) |
| `FreeOtpImporter` | `ImportersExtended.swift` (`FreeOtpImporter`, `SerializedHashMapParser`) | `freeotp.xml`, `freeotp_v2_api23/25/27/34/null_algo.xml` |
| `FreeOtpPlusImporter` | `ImportersExtended.swift` (`FreeOtpPlusImporter`) | `freeotp_plus.json`, `freeotp_plus_internal.xml` |
| `TotpAuthenticatorImporter` | `ImportersExtended.swift` (`TotpAuthenticatorImporter`) | `totp_authenticator.bin`, `totp_authenticator_internal.xml` |
| `AuthyImporter` | `ImportersExtended.swift` (`AuthyImporter`) | `authy_plain.xml`, `authy_encrypted.xml` |
| `AuthenticatorPlusImporter` | `ImportersExtended.swift` (`AuthenticatorPlusImporter`) | `authenticator_plus.zip` (ZipCrypto) |
| `StratumImporter` | `ImportersExtended.swift` (`StratumImporter`) | `stratum_plain.json`, `stratum_internal.db`, `stratum_encrypted.bin`, `stratum_encrypted_legacy.bin` |

## 5. Icons & Sorting / Querying

| Upstream Java | iOS Swift | Status |
| --- | --- | --- |
| `icons/IconPack.java` | `AegisCore/Icons/IconPack.swift` (`IconPack`) | Ported |
| `icons/IconPackManager.java` | `AegisCore/Icons/IconPack.swift` (`IconPackManager`) | Ported with path-traversal hardening verified against `IconPackTest` |
| `ui/models/AssignIconEntry.java` & `ui/AssignIconsActivity.java` | `AegisCore/Icons/IconSystem.swift` (`AssignIconEntry`, `IconResolver`, `IconImageProcessor`) | Ported |
| `ui/tasks/IconOptimizationTask.java` & `helpers/BitmapHelper.java` | `AegisCore/Icons/IconSystem.swift` (`IconImageProcessor`, `optimizeEntryIcons`) | Ported |
| `ui/dialogs/IconPickerDialog.java` | `Sources/AegisApp/IconPickerView.swift` + `BuiltInIconCatalog.swift` (90+ built-in issuer icons) | Ported |
| `helpers/comparators/*.java` & `SortCategory.java` | `AegisCore/Vault/VaultQueryAndTransfer.swift` (`AegisComparators`, `EntryQueryEngine`) | Ported |

## 6. Preferences & Settings

| Upstream Java | iOS Swift | Status |
| --- | --- | --- |
| `Preferences.java` | `AegisCore/Preferences/Preferences.swift` (`Preferences`) | Ported (all keys, masks, usage, reminders, backup results) |
| `PassReminderFreq`, `Theme`, `ViewMode`, `CopyBehavior`, `AccountNamePosition` | `AegisCore/Preferences/Preferences.swift` | Ported |
| `helpers/PasswordStrengthHelper.java` | `AegisCore/Preferences/Preferences.swift` (`PasswordStrengthEvaluator`) | Ported |

## 7. UI Screens & Flows

| Upstream Activity / Fragment / Dialog | iOS SwiftUI (`Sources/AegisApp/`) | Status |
| --- | --- | --- |
| `IntroActivity` (Welcome, Security Setup, Done) | `OnboardingView.swift` | Ported |
| `AuthActivity` (Password + Biometric Unlock) | `LockScreenView.swift` | Ported |
| `MainActivity` + `EntryListView` + `EntryHolder` | `MainVaultView.swift` (Normal/Compact/Small/Tiles, countdown rings, next code, tap-to-reveal, highlight, multi-select) | Ported |
| `EditEntryActivity` | `EntryEditView.swift` + `IconPickerView.swift` | Ported |
| `ScannerActivity` + `QrDecodeTask` | `ScannerView.swift` (AVFoundation camera + PhotosPicker + CoreImage) | Ported |
| `GroupManagerActivity` | `GroupsView.swift` | Ported |
| `PreferencesActivity` & all preference fragments | `SettingsView.swift` | Ported |
| `Dialogs.showExportDialog` + `ExportTask` | `ExportView.swift` + `MigrationWizardView.swift` | Ported |
| `ImportEntriesActivity` + `ImportFileTask` | `ImportFileView.swift` | Ported |
| `AssignIconsActivity` | `AssignIconsView.swift` | Ported |
| `ShareEntryActivity` / `TransferEntriesActivity` | `ShareEntryAndAuditViews.swift` (`ShareEntryView`) | Ported |
| `fragment_audit_log` | `ShareEntryAndAuditViews.swift` (`AuditLogFullView`) | Ported |
| `AboutActivity` / `LicensesActivity` / `ChangelogDialog` | `AboutAndBackupsView.swift` + `ChangelogAndLicensesView.swift` | Ported |
| `PanicResponderActivity` | `MigrationWizardView.swift` (`PanicWipeView`) | Ported |
| App switcher screenshot privacy protection | `AegisApp.swift` (`AppDelegate` privacy overlay) | Ported |

## 8. Tests Ported

| Upstream Test | iOS XCTest (`Tests/AegisTests/`) |
| --- | --- |
| `SCryptTest`, `HOTPTest`, `TOTPTest`, `MOTPTest`, `YAOTPTest`, `SlotTest`, `GoogleAuthInfoTest` | `CryptoAndOTPTests.swift` |
| `VaultTest`, `PreferencesTest` + repository/backup/ViewModel tests | `VaultAndPreferencesTests.swift` |
| `DatabaseImporterTest` (all 19 importers, 43 fixtures) | `DatabaseImporterTests.swift` |
| `IconPackTest` + security/restore/merge/panic tests | `IconPackAndSecurityTests.swift` |
| UI end-to-end journeys | `UITests/AegisUITests/AegisUITests.swift` |
