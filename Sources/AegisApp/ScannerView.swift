// SPDX-License-Identifier: GPL-3.0-only
//
// ScannerView.swift
// AegisApp
//
// QR code scanner matching Aegis `ScannerActivity`:
// - Live camera scanning using AVFoundation AVCaptureSession + AVCaptureMetadataOutput
// - Image QR decoding via PhotosUI picker + CoreImage CIDetector

import SwiftUI
import AVFoundation
import PhotosUI
import UIKit
import AegisCore

struct ScannerView: View {
    let onScanned: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var cameraStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var pickerItem: PhotosPickerItem? = nil
    @State private var showManualPaste = false
    @State private var pastedPayload = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                if cameraStatus == .authorized && !ProcessInfo.processInfo.arguments.contains("-UITestDisableCamera") {
                    QRScannerPreview { code in
                        onScanned(code)
                    }
                    .aspectRatio(1, contentMode: .fit)
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .stroke(AegisTheme.gold, lineWidth: 3)
                    )
                    .padding(.horizontal, 24)
                } else {
                    VStack(spacing: 14) {
                        Image(systemName: "qrcode.viewfinder")
                            .font(.system(size: 64))
                            .foregroundColor(AegisTheme.navy)
                        Text("Camera access unavailable")
                            .font(.headline)
                        Text("Grant camera permission in Settings, pick a QR code photo, or paste an otpauth:// URI below.")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 28)
                        if cameraStatus == .notDetermined {
                            Button("Request Camera Permission") {
                                AVCaptureDevice.requestAccess(for: .video) { granted in
                                    DispatchQueue.main.async {
                                        cameraStatus = granted ? .authorized : .denied
                                    }
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(AegisTheme.navy)
                            .accessibilityIdentifier("scanner_request_camera_button")
                        }
                    }
                    .padding(.vertical, 28)
                }

                VStack(spacing: 12) {
                    PhotosPicker(selection: $pickerItem, matching: .images) {
                        Label("Select QR from Photos", systemImage: "photo.on.rectangle")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.bordered)
                    .tint(AegisTheme.navy)
                    .padding(.horizontal, 24)
                    .accessibilityIdentifier("scanner_pick_photo_button")
                    .onChange(of: pickerItem) { newItem in
                        guard let newItem = newItem else { return }
                        Task {
                            if let data = try? await newItem.loadTransferable(type: Data.self),
                               let image = UIImage(data: data),
                               let decoded = QRCodeGenerator.decode(image: image).first {
                                onScanned(decoded)
                            }
                        }
                    }

                    Button {
                        showManualPaste.toggle()
                    } label: {
                        Label("Paste URI manually", systemImage: "doc.on.clipboard")
                            .font(.subheadline)
                            .padding(.vertical, 10)
                    }
                    .accessibilityIdentifier("scanner_paste_uri_button")
                }

                if showManualPaste {
                    HStack(spacing: 8) {
                        TextField("otpauth://...", text: $pastedPayload)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(10)
                            .background(RoundedRectangle(cornerRadius: 10).fill(Color(.secondarySystemGroupedBackground)))
                            .accessibilityIdentifier("scanner_uri_text_field")
                        Button("Submit") {
                            let trimmed = pastedPayload.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !trimmed.isEmpty {
                                onScanned(trimmed)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(AegisTheme.navy)
                        .accessibilityIdentifier("scanner_uri_submit_button")
                    }
                    .padding(.horizontal, 24)
                }

                Spacer()
            }
            .navigationTitle("Scan QR Code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .onAppear {
            if cameraStatus == .notDetermined {
                AVCaptureDevice.requestAccess(for: .video) { granted in
                    DispatchQueue.main.async {
                        cameraStatus = granted ? .authorized : .denied
                    }
                }
            }
        }
    }
}

/// UIKit AVFoundation QR capture view controller wrapped for SwiftUI.
struct QRScannerPreview: UIViewControllerRepresentable {
    let onCode: (String) -> Void

    func makeUIViewController(context: Context) -> QRScannerViewController {
        let vc = QRScannerViewController()
        vc.onCode = onCode
        return vc
    }

    func updateUIViewController(_ uiViewController: QRScannerViewController, context: Context) {}
}

final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: ((String) -> Void)?
    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var hasScanned = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        configureSession()
    }

    private func configureSession() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return
        }
        session.beginConfiguration()
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        if session.canAddOutput(output) {
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
            output.metadataObjectTypes = [.qr]
        }
        session.commitConfiguration()

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        previewLayer = layer

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.session.startRunning()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning {
            session.stopRunning()
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !hasScanned,
              let object = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              object.type == .qr,
              let stringValue = object.stringValue else {
            return
        }
        hasScanned = true
        if session.isRunning {
            session.stopRunning()
        }
        onCode?(stringValue)
    }
}
