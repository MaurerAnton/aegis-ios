// SPDX-License-Identifier: GPL-3.0-only
//
// LockScreenView.swift
// AegisApp
//
// Vault unlock screen matching Aegis `AuthActivity`:
// Password entry with submission, Face ID / Touch ID unlock, error display.

import SwiftUI
import AegisCore

struct LockScreenView: View {
    @ObservedObject var viewModel: VaultViewModel
    @State private var password: String = ""
    @State private var inlineError: String? = nil
    @FocusState private var passwordFocused: Bool

    private var canUseBiometrics: Bool {
        viewModel.biometricsEnabled && viewModel.biometricAuth.canEvaluateBiometrics()
    }

    var body: some View {
        VStack(spacing: 24) {
            Spacer()

            ZStack {
                Circle()
                    .fill(AegisTheme.navy)
                    .frame(width: 112, height: 112)
                Image(systemName: "lock.shield.fill")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 52, height: 52)
                    .foregroundColor(AegisTheme.gold)
            }

            VStack(spacing: 6) {
                Text("Aegis Authenticator")
                    .font(.title2.bold())
                    .accessibilityIdentifier("lock_title")
                Text("Vault is locked")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
                    .accessibilityIdentifier("lock_subtitle")
            }

            VStack(spacing: 14) {
                SecureField("Master password", text: $password)
                    .textContentType(.password)
                    .focused($passwordFocused)
                    .submitLabel(.go)
                    .onSubmit { attemptPasswordUnlock() }
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: 12).fill(Color(.secondarySystemGroupedBackground)))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12)
                            .stroke(inlineError != nil ? Color.red : Color.clear, lineWidth: 1.5)
                    )
                    .accessibilityIdentifier("lock_password_field")

                if let err = inlineError {
                    Text(err)
                        .font(.footnote)
                        .foregroundColor(.red)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityIdentifier("lock_error_label")
                }

                Button {
                    attemptPasswordUnlock()
                } label: {
                    Text("Unlock")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 15)
                        .background(AegisTheme.navy)
                        .foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                .accessibilityIdentifier("lock_unlock_button")

                if canUseBiometrics {
                    Button {
                        viewModel.unlockWithBiometrics()
                    } label: {
                        Label("Unlock with Face ID / Touch ID", systemImage: "faceid")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                            .background(RoundedRectangle(cornerRadius: 14).stroke(AegisTheme.gold, lineWidth: 1.5))
                            .foregroundColor(AegisTheme.navy)
                    }
                    .accessibilityIdentifier("lock_biometric_button")
                }
            }
            .padding(.horizontal, 28)

            Spacer()
        }
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
        .onAppear {
            if canUseBiometrics {
                viewModel.unlockWithBiometrics()
            } else {
                passwordFocused = true
            }
        }
    }

    private func attemptPasswordUnlock() {
        inlineError = nil
        guard !password.isEmpty else {
            inlineError = "Enter your master password."
            return
        }
        do {
            try viewModel.unlockWithPassword(password)
            password = ""
        } catch {
            inlineError = "Incorrect password. Please try again."
            password = ""
        }
    }
}
