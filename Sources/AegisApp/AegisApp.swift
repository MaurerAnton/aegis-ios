// SPDX-License-Identifier: GPL-3.0-only
//
// AegisApp.swift
// AegisApp
//
// Application entry point, UIApplicationDelegate with app-switcher privacy blur overlay,
// RootView managing lock state, environment preferences, toast notifications, and deep links.

import SwiftUI
import UIKit
import AegisCore

final class AppDelegate: NSObject, UIApplicationDelegate {
    static var isSecureScreenEnabled: () -> Bool = { true }
    private var privacyOverlay: UIView?

    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(showPrivacyOverlay),
            name: UIApplication.willResignActiveNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(hidePrivacyOverlay),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )
        return true
    }

    @objc private func showPrivacyOverlay() {
        guard Self.isSecureScreenEnabled(), let window = activeWindow(), privacyOverlay == nil else { return }
        let overlay = UIView(frame: window.bounds)
        overlay.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        overlay.backgroundColor = UIColor(red: 14 / 255, green: 27 / 255, blue: 51 / 255, alpha: 1.0)

        let iconView = UIImageView(image: UIImage(systemName: "shield.lefthalf.filled"))
        iconView.tintColor = UIColor(red: 245 / 255, green: 184 / 255, blue: 52 / 255, alpha: 1)
        iconView.contentMode = .scaleAspectFit
        iconView.translatesAutoresizingMaskIntoConstraints = false

        let label = UILabel()
        label.text = "Aegis Authenticator"
        label.textColor = .white
        label.font = .systemFont(ofSize: 20, weight: .semibold)
        label.textAlignment = .center
        label.translatesAutoresizingMaskIntoConstraints = false

        overlay.addSubview(iconView)
        overlay.addSubview(label)
        NSLayoutConstraint.activate([
            iconView.centerXAnchor.constraint(equalTo: overlay.centerXAnchor),
            iconView.centerYAnchor.constraint(equalTo: overlay.centerYAnchor, constant: -20),
            iconView.widthAnchor.constraint(equalToConstant: 84),
            iconView.heightAnchor.constraint(equalToConstant: 84),
            label.topAnchor.constraint(equalTo: iconView.bottomAnchor, constant: 14),
            label.centerXAnchor.constraint(equalTo: overlay.centerXAnchor)
        ])

        window.addSubview(overlay)
        privacyOverlay = overlay
    }

    @objc private func hidePrivacyOverlay() {
        privacyOverlay?.removeFromSuperview()
        privacyOverlay = nil
    }

    private func activeWindow() -> UIWindow? {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow }
    }
}

@main
struct AegisAppMain: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var viewModel: VaultViewModel
    @Environment(\.scenePhase) private var scenePhase

    init() {
        let args = ProcessInfo.processInfo.arguments
        let docsDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let baseDir: URL
        if args.contains("-UITestResetState") {
            let testDir = docsDir.appendingPathComponent("aegis-uitest", isDirectory: true)
            try? FileManager.default.removeItem(at: testDir)
            try? FileManager.default.createDirectory(at: testDir, withIntermediateDirectories: true)
            let suiteName = "aegis.uitest.prefs"
            let defaults = UserDefaults(suiteName: suiteName) ?? .standard
            defaults.removePersistentDomain(forName: suiteName)
            baseDir = testDir
            let prefs = Preferences(defaults: defaults, namespace: "aegis_uitest_")
            _viewModel = StateObject(wrappedValue: VaultViewModel(baseDirectory: baseDir, preferences: prefs))
        } else {
            baseDir = docsDir.appendingPathComponent("Aegis", isDirectory: true)
            try? FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
            let defaults = UserDefaults(suiteName: "com.maureranton.aegis.prefs") ?? .standard
            let prefs = Preferences(defaults: defaults)
            _viewModel = StateObject(wrappedValue: VaultViewModel(baseDirectory: baseDir, preferences: prefs))
        }
        AppDelegate.isSecureScreenEnabled = { [weak viewModel] in
            viewModel?.preferences.isSecureScreenEnabled ?? true
        }
    }

    var body: some Scene {
        WindowGroup {
            RootView(viewModel: viewModel)
                .onChange(of: scenePhase) { newPhase in
                    if newPhase == .background || newPhase == .inactive {
                        viewModel.handleLifecycleInactivity()
                    } else if newPhase == .active {
                        if !viewModel.repository.isEncryptionEnabled && viewModel.lockState == .locked {
                            viewModel.checkInitialState()
                        }
                    }
                }
        }
    }
}

struct RootView: View {
    @ObservedObject var viewModel: VaultViewModel
    @Environment(\.colorScheme) private var systemScheme

    private var isAmoled: Bool {
        AegisTheme.isAmoled(for: viewModel.preferences.currentTheme, systemScheme: systemScheme)
    }

    private var preferredScheme: ColorScheme? {
        AegisTheme.colorScheme(for: viewModel.preferences.currentTheme)
    }

    var body: some View {
        ZStack {
            Group {
                switch viewModel.lockState {
                case .setupRequired:
                    OnboardingView(viewModel: viewModel)
                case .locked:
                    LockScreenView(viewModel: viewModel)
                case .unlocked:
                    MainVaultView(viewModel: viewModel, isAmoled: isAmoled)
                }
            }
            .preferredColorScheme(preferredScheme)

            // Global toast overlay
            if let status = viewModel.statusMessage {
                VStack {
                    Spacer()
                    Text(status)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 10)
                        .background(Capsule().fill(AegisTheme.navy.opacity(0.94)))
                        .overlay(Capsule().stroke(AegisTheme.gold.opacity(0.6), lineWidth: 1))
                        .shadow(radius: 8)
                        .padding(.bottom, 84)
                        .accessibilityIdentifier("toast_message")
                }
                .transition(.move(edge: .bottom).combined(with: .opacity))
                .animation(.easeInOut(duration: 0.2), value: viewModel.statusMessage)
                .allowsHitTesting(false)
            }
        }
        .onAppear {
            AppDelegate.isSecureScreenEnabled = { [weak viewModel] in
                viewModel?.preferences.isSecureScreenEnabled ?? true
            }
        }
    }
}
