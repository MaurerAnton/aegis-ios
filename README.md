<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Aegis Authenticator for iOS

A native Swift / SwiftUI iOS port of **Aegis Authenticator** (`beemdevelopment/Aegis`, GPL-3.0-only), the flagship open-source 2FA vault for Android.

## Key Highlights

- **100% Vault Cryptography Compatibility**: Pure-Swift RFC 7914 **scrypt** KDF + Apple CryptoKit **AES-256-GCM** vault slots (`PasswordSlot`, `BiometricSlot`, `RawSlot`) — decrypts real Android Aegis encrypted vault backups byte-for-byte and exports backups Android Aegis can open.
- **Complete OTP Engines**: TOTP (RFC 6238 SHA-1/256/512), HOTP (RFC 4226 with persistent counter increment), Steam Guard (5-character custom alphabet), Yandex OTP (SHA-256 + 13-bit BCH secret checksum validation), and Mobile-OTP (mOTP MD5).
- **Biometric Unlock**: Face ID / Touch ID via `LocalAuthentication` with Keychain-backed biometric master-key wrapping (`BiometricSlot`), password lock, auto-lock timeout, and app-switcher privacy blur overlay.
- **All 19 Backup Importers**: Aegis (plain & encrypted), Google Authenticator (SQLite + `otpauth-migration://` protobuf wire decoder), andOTP (plain, PBKDF2 encrypted, legacy SHA-256), 2FAS (schema v1–v4 plain & encrypted), FreeOTP (v1 XML & v2 Java Serialized HashMap + PBKDF2 + AES-GCM + ASN.1 nonce), FreeOTP+, Bitwarden (JSON & CSV), Proton Authenticator (plain & Argon2id + AES-GCM), Stratum / Authenticator Pro (plain JSON, Argon2id + AES-GCM, legacy PBKDF2 + AES-CBC, internal SQLite), Ente Auth, Authy (plain & encrypted), Battle.net Authenticator, Steam Guard (`.maFile` new & legacy), TOTP Authenticator (encrypted & internal XML), Authenticator Plus (ZipCrypto encrypted ZIP), Duo, WinAuth, Microsoft Authenticator (SQLite), and plaintext `otpauth://` URI lists.
- **Full Export Suite**: Encrypted Aegis JSON (custom password), plaintext Aegis JSON, `otpauth://` URI list, offline HTML QR report, and paginated Google Authenticator migration QR codes.
- **Vault Organization & Security**: Groups, sorting (custom drag, account/issuer A–Z/Z–A, most used, last used), multi-term search (issuer/name/note/groups), tap-to-reveal, highlight entry, next-code preview, code grouping (2/3/4/halves/none), 4 view modes (Normal/Compact/Small/Tiles), icon packs (`.zip` with `pack.json`, path-traversal hardened) + 90+ built-in issuer icons, versioned local backups, audit log, security audit dashboard, panic wipe, and time-sync check.

## Repository Layout

- `Sources/AegisCore/` — Pure logic library: encoding, pure-Swift scrypt/Salsa20/Argon2/BLAKE2b, AES-256-GCM vault slots, OTP engines, `otpauth://` & Google Auth migration protobuf codec, all 19 importers, icon packs, preferences, audit log, backups, and ViewModels.
- `Sources/AegisApp/` — SwiftUI app UI: onboarding, lock screen, main vault with live countdown rings, entry editor, QR scanner (AVFoundation + Photos + CoreImage), groups, settings, export/import, backups, assign icons, share token, audit log, migration wizard, panic wipe, about & licenses.
- `Tests/AegisTests/` — Port of all upstream Aegis unit tests + 44 real upstream backup fixtures in `Fixtures/`.
- `UITests/AegisUITests/` — End-to-end XCUITest user journeys on iOS Simulator.

## Build & Test

Built and verified on GitHub Actions `macos-15` using XcodeGen (`project.yml`), `xcodebuild test` (Unit + UI tests on iPhone Simulator with coverage), `tools/tidy.py` hygiene/SPDX/LOC check, and Release `arm64` unsigned `.ipa` packaging.

## License

Licensed under the GNU General Public License v3.0 (`GPL-3.0-only`). See `LICENSE` and `NOTICE`.
