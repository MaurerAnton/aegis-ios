// SPDX-License-Identifier: GPL-3.0-only
//
// OnboardingView.swift
// AegisApp
//
// 3-step onboarding flow matching Aegis `IntroActivity`:
// Welcome -> Security Setup (password + optional biometrics or skip) -> Done.

import SwiftUI
import AegisCore

struct OnboardingView: View {
    @ObservedObject var viewModel: VaultViewModel
    @State private var step: Int = 0
    @State private var password: String = ""
    @State private var confirmPassword: String = ""
    @State private var useBiometrics: Bool = true
    @State private var errorMessage: String? = nil

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                // Step indicator
                HStack(spacing: 8) {
                    ForEach(0..<3, id: \.self) { idx in
                        Capsule()
                            .fill(idx == step ? AegisTheme.gold : Color.secondary.opacity(0.25))
                            .frame(height: 5)
                            .animation(.easeInOut(duration: 0.2), value: step)
                    }
                }
                .padding(.horizontal, 24)
                .padding(.top, 16)

                TabView(selection: $step) {
                    welcomeStep.tag(0)
                    securityStep.tag(1)
                    doneStep.tag(2)
                }
                .tabViewStyle(.page(indexDisplayMode: .never))
            }
            .background(Color(.systemGroupedBackground).ignoresSafeArea())
            .navigationBarHidden(true)
        }
        .accessibilityIdentifier("onboarding_view")
    }

    // MARK: Step 0 - Welcome

    private var welcomeStep: some View {
        VStack(spacing: 24) {
            Spacer()
            ZStack {
                RoundedRectangle(cornerRadius: 30, style: .continuous)
                    .fill(AegisTheme.navy)
                    .frame(width: 136, height: 136)
                Image(systemName: "shield.lefthalf.filled")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 72, height: 72)
                    .foregroundColor(AegisTheme.gold)
            }
            .shadow(color: AegisTheme.navy.opacity(0.25), radius: 16, y: 8)

            Text("Welcome to Aegis")
                .font(.largeTitle.bold())
                .accessibilityIdentifier("onboarding_welcome_title")

            Text("A free, secure, open-source two-factor authenticator supporting TOTP, HOTP, Steam, Yandex, mOTP, and 100% compatible encrypted Aegis vault backups.")
                .font(.body)
                .multilineTextAlignment(.center)
                .foregroundColor(.secondary)
                .padding(.horizontal, 28)

            VStack(alignment: .leading, spacing: 12) {
                featureRow(icon: "lock.shield", title: "AES-256-GCM + scrypt", subtitle: "Byte-compatible with Android Aegis vaults")
                featureRow(icon: "qrcode.viewfinder", title: "QR & Photo Scanner", subtitle: "Scan or import otpauth:// URIs")
                featureRow(icon: "folder.badge.gearshape", title: "Groups, Icons & Backups", subtitle: "Organize tokens and export safely")
            }
            .padding(.horizontal, 24)

            Spacer()

            Button {
                step = 1
            } label: {
                Text("Get started")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 15)
                    .background(AegisTheme.navy)
                    .foregroundColor(.white)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
            .accessibilityIdentifier("onboarding_get_started_button")
        }
    }

    // MARK: Step 1 - Security Setup

    private var securityStep: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Protect your vault")
                    .font(.largeTitle.bold())
                    .padding(.top, 28)

                Text("Set a master password to encrypt your vault with AES-256-GCM and scrypt. You can also skip encryption to test first.")
                    .font(.subheadline)
                    .foregroundColor(.secondary)

                VStack(alignment: .leading, spacing: 12) {
                    SecureField("Master password", text: $password)
                        .textContentType(.newPassword)
                        .padding(14)
                        .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))
                        .accessibilityIdentifier("onboarding_password_field")

                    SecureField("Confirm master password", text: $confirmPassword)
                        .textContentType(.newPassword)
                        .padding(14)
                        .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))
                        .accessibilityIdentifier("onboarding_confirm_password_field")

                    if !password.isEmpty {
                        let evaluation = PasswordStrengthEvaluator.evaluate(password)
                        VStack(alignment: .leading, spacing: 6) {
                            ProgressView(value: Double(evaluation.score + 1), total: 5)
                                .tint(strengthColor(evaluation.score))
                            Text(evaluation.warning ?? evaluation.label)
                                .font(.caption)
                                .foregroundColor(evaluation.warning != nil ? .orange : .secondary)
                                .accessibilityIdentifier("onboarding_strength_label")
                        }
                    }
                }

                Toggle(isOn: $useBiometrics) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Enable Face ID / Touch ID unlock")
                            .font(.body.weight(.medium))
                        Text("Stores a protected BiometricSlot in your vault")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))
                .accessibilityIdentifier("onboarding_biometrics_toggle")

                if let errorMessage = errorMessage {
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundColor(.red)
                        .accessibilityIdentifier("onboarding_error_label")
                }

                Button {
                    createEncrypted()
                } label: {
                    Text("Create encrypted vault")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 15)
                        .background(AegisTheme.navy)
                        .foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                .accessibilityIdentifier("onboarding_create_vault_button")

                Button {
                    try? viewModel.createPlaintextVault()
                } label: {
                    Text("Skip encryption (use unencrypted vault)")
                        .font(.subheadline.weight(.medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .foregroundColor(.secondary)
                }
                .accessibilityIdentifier("onboarding_skip_encryption_button")

                Button {
                    step = 0
                } label: {
                    Text("Back")
                        .font(.subheadline)
                        .foregroundColor(AegisTheme.navy)
                        .frame(maxWidth: .infinity)
                }
                .padding(.top, 4)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 32)
        }
    }

    // MARK: Step 2 - Done

    private var doneStep: some View {
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: "checkmark.shield.fill")
                .resizable()
                .scaledToFit()
                .frame(width: 88, height: 88)
                .foregroundColor(.green)

            Text("You're all set")
                .font(.largeTitle.bold())

            Text("Add your first 2FA token manually or by scanning a QR code. You can also import existing backups from Android Aegis, Google Authenticator, 2FAS, andOTP, FreeOTP, Proton, Stratum, Bitwarden, and more.")
                .font(.body)
                .multilineTextAlignment(.center)
                .foregroundColor(.secondary)
                .padding(.horizontal, 28)

            Spacer()
        }
    }

    private func featureRow(icon: String, title: String, subtitle: String) -> some View {
        HStack(spacing: 14) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundColor(AegisTheme.gold)
                .frame(width: 34)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                Text(subtitle)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            Spacer()
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))
    }

    private func createEncrypted() {
        errorMessage = nil
        guard !password.isEmpty else {
            errorMessage = "Password cannot be empty."
            return
        }
        guard password == confirmPassword else {
            errorMessage = "Passwords do not match."
            return
        }
        do {
            try viewModel.createEncryptedVault(password: password, enableBiometrics: useBiometrics)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func strengthColor(_ score: Int) -> Color {
        switch score {
        case 0, 1: return .red
        case 2: return .yellow
        case 3: return .green
        default: return .green
        }
    }
}
